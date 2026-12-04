"""Sensor Buoy Transport Protocol (Scenario 3: Bay Area Sensor Network).

Designed for low-bitrate (100 bps buoy / 400 bps backhaul, 60x scaled in sim),
lossy radio links with routine readings (5 min latency budget) and urgent alarms
(30 s deadline).

Key mechanisms:
- Compact binary framing with varint IDs/seqs, contiguous/uniform batch modes,
  message fragmentation fallback, and CRC-8 integrity verification.
- Deadline- and pattern-aware batching: routine readings coalesce up to 256 B
  normally (automatically tightening to 192 B under detected backhaul congestion
  or elevated RTT to protect alarm head-of-line delay), with balanced splitting
  and per-buoy TDMA stagger to avoid collisions at the Campanile radio switch.
- Strict priority for urgent alarms: alarms bypass routine batching, pacing, and
  cwnd, stay compact (~40 wire bytes), retransmit aggressively before their
  deadline, and emit a proactive redundant copy during detected heavy loss bursts.
- Size-aware RTT estimation (separating fixed delay from link serialization) so
  small alarms recover rapidly without causing spurious retransmits on batches.
- Cumulative + selective ACKs (SACK), receiver-side delayed-ACK coalescing on
  both multi-packet trains (MORE flag) and steady/long-run routine streams
  (PKT_BATCH_NOACK), plus gateway-assisted pacing hints in the ACK header.
- Tiny 3-byte PROBE packets on large-packet timeouts and link blackouts with
  bounded exponential backoff, avoiding wasted data retransmits on lost ACKs
  or link outages while recovering rapidly once connectivity returns.
"""

from __future__ import annotations

import math
import re
from collections import deque
from dataclasses import dataclass

from transportlab.api import MAX_DATAGRAM, Receiver, Sender

SCENARIO = "sensor"

WIRE_HEADER_BYTES = 28

# Top 2 bits of byte 0 identify packet type.
PKT_BATCH = 0
PKT_ACK = 1
PKT_PROBE = 2
PKT_BATCH_NOACK = 3

# Batch payload encoding modes (bits 3..2 of byte 0 for PKT_BATCH / PKT_BATCH_NOACK).
MODE_CONTIG_UNIFORM = 0
MODE_DELTA_UNIFORM = 1
MODE_GENERAL = 2
MODE_FRAG = 3

# Byte-0 flag masks for PKT_BATCH.
FLAG_URGENT = 0x20
FLAG_MORE = 0x10

# Byte-0 flag masks for PKT_BATCH_NOACK (reusing unused URGENT/MORE bits).
NOACK_FLAG_SCALE60 = 0x20
NOACK_FLAG_LONG = 0x10

# Byte-0 flag masks for PKT_ACK.
ACK_FLAG_SACK = 0x20
ACK_FLAG_PROBE_REPLY = 0x10

# Sensor link tuning (scaled wire units: 6 kbps buoy, 24 kbps shore backhaul).
DEFAULT_LINK_BPS = 6000.0
DEFAULT_SEC_PER_BYTE = 1.0 / 600.0   # 1/(6000/8) + 1/(24000/8)
MAX_ROUTINE_BATCH_BYTES = 256        # <= ~290 wire bytes => <= 0.39 s serial time
CONGESTED_BATCH_BYTES = 192          # tighter cap under backhaul congestion/delay
MIN_EFFICIENT_BATCH_BYTES = 128      # hold smaller routine queues to coalesce
PROBE_WIRE_THRESHOLD = 110           # probe first on timeout if wire bytes >= this
DELACK_TRAIN_S = 0.55                # delayed-ACK wait when sender sets MORE=1
DELACK_SHORT_S = 5.8                 # receiver delayed-ACK wait for steady NOACK
DELACK_LONG_S = 6.8                  # receiver delayed-ACK wait for sparse NOACK
ROUTINE_MAX_HOLD_S = 3.55            # max batching hold for a routine reading
MAX_FRAG_PAYLOAD = MAX_DATAGRAM - 32


def _make_crc8_table() -> tuple[int, ...]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if (c & 0x80) else (c << 1) & 0xFF
        table.append(c)
    return tuple(table)


_CRC8_TABLE = _make_crc8_table()


def crc8(data: bytes | bytearray) -> int:
    c = 0
    tbl = _CRC8_TABLE
    for b in data:
        c = tbl[c ^ b]
    return c


def encode_varint(n: int) -> bytes:
    if n < 0x80:
        return bytes((n,))
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while offset < n:
        b = buf[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, offset
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def _encode_count_hint(count: int) -> tuple[int, bytes]:
    if count == 1:
        return 0, b""
    if count == 2:
        return 1, b""
    if count == 4:
        return 2, b""
    return 3, encode_varint(count)


def _decode_count_hint(hint: int, buf: bytes, offset: int) -> tuple[int, int]:
    if hint == 0:
        return 1, offset
    if hint == 1:
        return 2, offset
    if hint == 2:
        return 4, offset
    return decode_varint(buf, offset)


def encode_batch(
    seq: int,
    msgs: list,
    urgent: bool,
    more: bool,
    no_ack: bool = False,
    long_dack: bool = False,
    scale60: bool = False,
) -> bytes:
    """Pack one or more complete AppMessages into a single compact datagram."""
    ordered = sorted(msgs, key=lambda m: m.msg_id)
    count = len(ordered)
    ids = [m.msg_id for m in ordered]
    payloads = [m.payload for m in ordered]
    sizes = [len(p) for p in payloads]

    uniform = all(s == sizes[0] for s in sizes)
    contig = all(ids[i] == ids[i - 1] + 1 for i in range(1, count))

    if uniform and contig:
        mode = MODE_CONTIG_UNIFORM
    elif uniform:
        mode = MODE_DELTA_UNIFORM
    else:
        mode = MODE_GENERAL

    hint, count_bytes = _encode_count_hint(count)
    if no_ack and not urgent:
        b0 = (
            (PKT_BATCH_NOACK << 6)
            | (NOACK_FLAG_SCALE60 if scale60 else 0)
            | (NOACK_FLAG_LONG if long_dack else 0)
            | (mode << 2)
            | hint
        )
    else:
        b0 = (
            (PKT_BATCH << 6)
            | (FLAG_URGENT if urgent else 0)
            | (FLAG_MORE if more else 0)
            | (mode << 2)
            | hint
        )

    out = bytearray()
    out.append(b0)
    out.extend(encode_varint(seq))
    out.extend(count_bytes)
    out.extend(encode_varint(ids[0]))

    if mode == MODE_DELTA_UNIFORM:
        for i in range(1, count):
            out.extend(encode_varint(ids[i] - ids[i - 1] - 1))
    elif mode == MODE_GENERAL:
        for i in range(1, count):
            out.extend(encode_varint(ids[i] - ids[i - 1] - 1))
        for i in range(count - 1):
            out.extend(encode_varint(sizes[i]))

    for p in payloads:
        out.extend(p)
    out.append(crc8(out))
    return bytes(out)


def encode_fragment(
    seq: int, msg_id: int, total_frags: int, frag_idx: int, chunk: bytes, urgent: bool, more: bool
) -> bytes:
    b0 = (
        (PKT_BATCH << 6)
        | (FLAG_URGENT if urgent else 0)
        | (FLAG_MORE if more else 0)
        | (MODE_FRAG << 2)
    )
    out = bytearray()
    out.append(b0)
    out.extend(encode_varint(seq))
    out.extend(encode_varint(msg_id))
    out.extend(encode_varint(total_frags))
    out.extend(encode_varint(frag_idx))
    out.extend(chunk)
    out.append(crc8(out))
    return bytes(out)


def encode_ack(
    expected_seq: int,
    sack_mask: int,
    is_probe_reply: bool,
    pace_level: int,
    active_buoys: int,
) -> bytes:
    has_sack = sack_mask != 0
    b0 = (
        (PKT_ACK << 6)
        | (ACK_FLAG_SACK if has_sack else 0)
        | (ACK_FLAG_PROBE_REPLY if is_probe_reply else 0)
        | ((max(0, min(3, pace_level)) & 0x03) << 2)
        | (max(0, min(3, active_buoys - 1)) & 0x03)
    )
    out = bytearray()
    out.append(b0)
    out.extend(encode_varint(expected_seq))
    if has_sack:
        out.extend(encode_varint(sack_mask))
    out.append(crc8(out))
    return bytes(out)


def encode_probe(highest_seq: int, urgent: bool = False) -> bytes:
    b0 = (PKT_PROBE << 6) | (FLAG_URGENT if urgent else 0)
    out = bytearray()
    out.append(b0)
    out.extend(encode_varint(highest_seq))
    out.append(crc8(out))
    return bytes(out)


def _host_index(name: str) -> int:
    m = re.search(r"(\d+)$", name)
    return int(m.group(1)) if m else 0


@dataclass
class _InflightPkt:
    seq: int
    packet: bytes
    wire_bytes: int
    is_urgent: bool
    more: bool
    no_ack: bool
    deadline_at: float | None
    first_sent: float
    last_sent: float
    tx_count: int
    probe_count: int
    rto: float
    next_action_at: float
    waiting_probe: bool = False
    fast_retxed: bool = False
    fec_pending: bool = False


class _DestState:
    """Per-destination sender state."""

    def __init__(self, dst: str, host_name: str):
        self.dst = dst
        self.host_name = host_name
        self.next_seq = 0
        self.urgent_queue: list = []
        self.routine_queue: list = []
        self.inflight: dict[int, _InflightPkt] = {}

        # Timescale adaptation (1.0 in scaled mode, 60.0 in realistic mode).
        self.scale = 1.0
        self.max_deadline_seen = 0.0

        # Size-aware RTT estimation.
        self.srtt_fixed: float | None = None
        self.rttvar = 0.04
        self.sec_per_byte = DEFAULT_SEC_PER_BYTE
        self.est_link_bps = DEFAULT_LINK_BPS
        self.fast_link = False

        # Pacing, congestion, loss-burst, and blackout tracking.
        self.nic_free_at = 0.0
        self.pace_level = 0
        self.active_buoys = 1
        self.cwnd = 2
        self.in_recovery = False
        self.probe_inflight_until = 0.0
        self.consec_probe_misses = 0
        self.recent_outcomes: deque[int] = deque(maxlen=10)
        self.train_pending = False

        # Inter-burst and inter-send gap tracking.
        self.last_routine_offer: float | None = None
        self.recent_burst_gaps: deque[float] = deque(maxlen=6)
        self.last_routine_send: float | None = None
        self.recent_send_gaps: deque[float] = deque(maxlen=6)
        self.consec_noack = 0
        self.routine_pkts_sent = 0
        self.ack_skip_cooldown = 0
        self.staggered_stream = False

        # Deterministic TDMA stagger across buoys (0, 0.14, 0.28, 0.42 s) so
        # simultaneous bursts drain cleanly through the 24 kbps radio backhaul.
        self.stagger_s = (_host_index(host_name) % 4) * 0.14

    def heavy_loss(self) -> bool:
        """True only when >= 2 drops occurred in the recent packet window."""
        if len(self.recent_outcomes) < 3:
            return False
        losses = sum(self.recent_outcomes)
        return losses >= 2 and (losses / len(self.recent_outcomes)) >= 0.20

    def is_congested(self) -> bool:
        if self.fast_link:
            return False
        if self.pace_level >= 1:
            return True
        if self.srtt_fixed is not None and self.srtt_fixed > 0.125 * self.scale:
            return True
        return self.rttvar > 0.055 * self.scale


class SensorSender(Sender):
    def on_start(self):
        self._dests: dict[str, _DestState] = {}

    def _dest(self, dst: str) -> _DestState:
        st = self._dests.get(dst)
        if st is None:
            st = _DestState(dst, self.name)
            self._dests[dst] = st
        return st

    def _maybe_detect_scale(self, st: _DestState, deadline_s: float | None) -> None:
        if deadline_s is not None:
            if deadline_s > st.max_deadline_seen:
                st.max_deadline_seen = deadline_s
            if deadline_s >= 100.0 and st.scale == 1.0:
                self._apply_scale(st, 60.0)

    def _apply_scale(self, st: _DestState, new_scale: float) -> None:
        ratio = new_scale / st.scale
        st.scale = new_scale
        st.sec_per_byte *= ratio
        st.est_link_bps /= ratio
        st.rttvar *= ratio
        if st.srtt_fixed is not None:
            st.srtt_fixed *= ratio

    def _is_urgent(self, st: _DestState, msg) -> bool:
        d = msg.deadline_s
        if d is None:
            return False
        if d <= 1.5 * st.scale:
            return True
        if st.max_deadline_seen >= 4.0 * st.scale and d <= 0.25 * st.max_deadline_seen:
            return True
        return False

    def _max_batch_bytes(self, st: _DestState) -> int:
        return CONGESTED_BATCH_BYTES if st.is_congested() else MAX_ROUTINE_BATCH_BYTES

    def _pred_rtt(self, st: _DestState, wire_bytes: int) -> float:
        fixed = st.srtt_fixed if st.srtt_fixed is not None else 0.072 * st.scale
        return max(0.005, fixed + wire_bytes * st.sec_per_byte)

    def _calc_rto(self, st: _DestState, wire_bytes: int, is_urgent: bool, more: bool) -> float:
        pred = self._pred_rtt(st, wire_bytes)
        if is_urgent:
            margin = max(0.032 * st.scale, 1.8 * st.rttvar)
            rto = pred + margin
            floor = max(pred * 1.12, 0.150 * st.scale if not st.fast_link else 0.05)
            ceil = max(pred * 1.22, 0.205 * st.scale)
            return max(floor, min(rto, ceil))

        queue_headroom = (
            (0.07 * max(0, st.active_buoys - 1) + 0.16 * st.pace_level) * st.scale
            if not st.fast_link
            else 0.0
        )
        margin = max(0.20 * st.scale, 4.0 * st.rttvar) + queue_headroom
        extra = (DELACK_TRAIN_S * st.scale) if (more and not st.fast_link) else 0.0
        rto = pred + margin + extra
        floor = 0.35 * st.scale if not st.fast_link else 0.05
        return max(floor, min(rto, 5.0 * st.scale))

    def _update_rtt(self, st: _DestState, rtt: float, wire_bytes: int) -> None:
        if rtt <= 0:
            return
        if st.srtt_fixed is None and rtt > 4.0 and st.scale == 1.0:
            self._apply_scale(st, 60.0)

        serial_est = wire_bytes * st.sec_per_byte
        if rtt < serial_est * 0.65:
            st.sec_per_byte = max(1e-7, (rtt * 0.5) / max(1, wire_bytes + 32))
            st.est_link_bps = max(st.est_link_bps, 8.0 / st.sec_per_byte)
            if st.est_link_bps > 100_000.0:
                st.fast_link = True
                st.cwnd = 8

        fixed = max(0.002, rtt - wire_bytes * st.sec_per_byte)
        if st.srtt_fixed is None:
            st.srtt_fixed = fixed
            st.rttvar = max(0.02 * st.scale, fixed * 0.4)
        else:
            err = abs(fixed - st.srtt_fixed)
            st.rttvar = 0.75 * st.rttvar + 0.25 * err
            st.srtt_fixed = 0.875 * st.srtt_fixed + 0.125 * fixed

    def _active_inflight_count(self, st: _DestState) -> int:
        return sum(1 for p in st.inflight.values() if not p.no_ack)

    def _unacked_noack_count(self, st: _DestState) -> int:
        return sum(1 for p in st.inflight.values() if p.no_ack)

    def _can_defer_ack(self, st: _DestState) -> tuple[bool, bool, float]:
        """Return (defer_ack, long_dack, backup_timeout_s) for receiver delayed ACK."""
        if st.fast_link or st.in_recovery or st.heavy_loss():
            return False, False, 0.0
        if st.ack_skip_cooldown > 0:
            return False, False, 0.0

        # Staggered continuous streams (Poisson / periodic): only 1 of ~4-6
        # readings in a batch sits at the oldest boundary, so alternating
        # NO_ACK (every 2nd packet) cuts routine ACKs by ~50% while keeping p95
        # well below 300 s (no chained double-NO_ACK delays).
        if st.staggered_stream and st.routine_pkts_sent >= 1:
            if self._unacked_noack_count(st) == 0 and st.consec_noack == 0:
                return True, False, (DELACK_SHORT_S + 0.65) * st.scale
            return False, False, 0.0

        # Non-staggered bursts: wait for >= 2 observed inter-send gaps so short
        # sparse trials (basic_workload) never defer ACK prematurely.
        if len(st.recent_send_gaps) < 2 or self._unacked_noack_count(st) >= 1:
            return False, False, 0.0

        ordered = sorted(st.recent_send_gaps)
        median_gap = ordered[len(ordered) // 2]

        if median_gap <= 6.5 * st.scale:
            return True, False, (DELACK_SHORT_S + 0.65) * st.scale
        if st.routine_pkts_sent >= 4:
            return True, True, (DELACK_LONG_S + 0.65) * st.scale
        return False, False, 0.0

    def on_app_data(self, msg):
        now = self.now()
        st = self._dest(msg.dst)
        self._maybe_detect_scale(st, msg.deadline_s)

        if self._is_urgent(st, msg):
            st.urgent_queue.append(msg)
            self._schedule_drive(st, 0.0)
            return

        if st.last_routine_offer is not None:
            gap = now - st.last_routine_offer
            if gap > 0.45 * st.scale:
                st.recent_burst_gaps.append(gap)
        st.last_routine_offer = now
        st.routine_queue.append(msg)
        self._schedule_routine_flush(st)

    def _routine_flush_at(self, st: _DestState) -> float | None:
        if not st.routine_queue:
            return None
        now = self.now()
        if st.fast_link or st.train_pending:
            return now

        total_bytes = sum(m.size for m in st.routine_queue)
        oldest = min(m.offered_s for m in st.routine_queue)
        newest = max(m.offered_s for m in st.routine_queue)
        cap = self._max_batch_bytes(st)

        if total_bytes >= cap:
            return max(now, newest + st.stagger_s * st.scale)

        est_rto = self._calc_rto(st, total_bytes + 36, is_urgent=False, more=False)

        staggered = (newest - oldest) > 0.1 * st.scale or len(st.routine_queue) <= 2
        # Hold budget leaves room for one full loss recovery (RTO + probe +
        # retransmit, ~1.35 s scaled) inside the 5 s latency budget, so packets
        # that are lost once still land under the p95 limit on lossy workloads.
        latest = oldest + ROUTINE_MAX_HOLD_S * st.scale
        for m in st.routine_queue:
            if m.deadline_s is not None:
                if staggered or total_bytes < MIN_EFFICIENT_BATCH_BYTES:
                    margin = max(
                        1.45 * st.scale,
                        min(1.65 * st.scale, 1.3 * est_rto + 0.55 * st.scale),
                    )
                else:
                    margin = max(1.55 * st.scale, min(1.85 * st.scale, 2.0 * est_rto))
                margin = min(margin, 0.65 * m.deadline_s)
                cand = m.offered_s + max(0.0, m.deadline_s - margin)
                if cand < latest:
                    latest = cand

        if total_bytes < MIN_EFFICIENT_BATCH_BYTES:
            return max(now, latest)

        long_gaps = [g for g in st.recent_burst_gaps if g > 4.0 * st.scale]
        if long_gaps and len(long_gaps) >= max(1, (len(st.recent_burst_gaps) + 1) // 2):
            idle_flush = newest + 0.35 * st.scale + st.stagger_s * st.scale
            return max(now, min(latest, idle_flush))
        return max(now, latest)

    def _schedule_routine_flush(self, st: _DestState) -> None:
        flush_at = self._routine_flush_at(st)
        if flush_at is None:
            return
        self._schedule_drive(st, max(0.0, flush_at - self.now()))

    def _schedule_drive(self, st: _DestState, delay: float) -> None:
        name = f"drv:{st.dst}"
        target = self.now() + max(0.0, delay)
        earliest = self._next_event_time(st)
        if earliest is not None and earliest < target:
            target = earliest
        self.set_timer(name, max(0.0, target - self.now()))

    def _next_event_time(self, st: _DestState) -> float | None:
        now = self.now()
        times: list[float] = []
        if st.urgent_queue:
            times.append(now)
        if st.routine_queue:
            fa = self._routine_flush_at(st)
            if fa is not None and self._active_inflight_count(st) < st.cwnd and not st.in_recovery:
                times.append(max(fa, st.nic_free_at))
        for p in st.inflight.values():
            times.append(p.next_action_at)
        return min(times) if times else None

    def _rearm_timer(self, st: _DestState) -> None:
        name = f"drv:{st.dst}"
        nxt = self._next_event_time(st)
        if nxt is None:
            self.cancel_timer(name)
        else:
            self.set_timer(name, max(0.0, nxt - self.now()))

    def _send_wire(self, st: _DestState, payload: bytes, is_urgent: bool) -> float:
        now = self.now()
        wire_bytes = len(payload) + WIRE_HEADER_BYTES
        self.send_datagram(payload, to=st.dst)
        serial_s = (wire_bytes * 8.0) / max(1.0, st.est_link_bps)
        pace_mult = 1.0 if is_urgent else (1.0 + 0.20 * st.pace_level)
        st.nic_free_at = max(st.nic_free_at, now) + serial_s * pace_mult
        return st.nic_free_at

    def _pop_routine_batch(self, st: _DestState) -> tuple[list, bool]:
        """Select a balanced routine batch <= cap, avoiding tiny orphan leftovers."""
        if not st.routine_queue:
            return [], False
        first = st.routine_queue[0]
        cap = self._max_batch_bytes(st)
        if first.size > MAX_FRAG_PAYLOAD:
            return [st.routine_queue.pop(0)], True
        if first.size >= cap:
            return [st.routine_queue.pop(0)], False

        avail = []
        avail_bytes = 0
        for m in st.routine_queue:
            if m.size > MAX_FRAG_PAYLOAD:
                break
            avail.append(m)
            avail_bytes += m.size

        if avail_bytes <= cap and len(avail) <= 16:
            batch = st.routine_queue[: len(avail)]
            del st.routine_queue[: len(avail)]
            return batch, False

        n_chunks = max(2, math.ceil(avail_bytes / cap))
        target_bytes = math.ceil(avail_bytes / n_chunks)
        target_bytes = min(cap, max(MIN_EFFICIENT_BATCH_BYTES, target_bytes))

        batch = []
        total = 0
        while st.routine_queue:
            m = st.routine_queue[0]
            if m.size > MAX_FRAG_PAYLOAD:
                break
            if batch and (total + m.size > target_bytes or len(batch) >= 16):
                break
            batch.append(st.routine_queue.pop(0))
            total += m.size
        return batch, False

    def _emit_messages(
        self,
        st: _DestState,
        msgs: list,
        is_urgent: bool,
        needs_frag: bool,
        more: bool,
        no_ack: bool = False,
        long_dack: bool = False,
        backup_delay: float = 0.0,
    ) -> None:
        now = self.now()
        if needs_frag:
            msg = msgs[0]
            payload = msg.payload
            total_frags = (len(payload) + MAX_FRAG_PAYLOAD - 1) // MAX_FRAG_PAYLOAD
            deadline_at = None if msg.deadline_s is None else (msg.offered_s + msg.deadline_s)
            for idx in range(total_frags):
                chunk = payload[idx * MAX_FRAG_PAYLOAD : (idx + 1) * MAX_FRAG_PAYLOAD]
                frag_more = more or (idx < total_frags - 1)
                seq = st.next_seq
                st.next_seq += 1
                pkt = encode_fragment(
                    seq, msg.msg_id, total_frags, idx, chunk, is_urgent, frag_more
                )
                self._launch_packet(st, seq, pkt, is_urgent, frag_more, False, deadline_at, now)
            return

        if not is_urgent and len(msgs) >= 2:
            span = max(m.offered_s for m in msgs) - min(m.offered_s for m in msgs)
            if span > 0.5 * st.scale:
                st.staggered_stream = True

        seq = st.next_seq
        st.next_seq += 1
        pkt = encode_batch(
            seq,
            msgs,
            urgent=is_urgent,
            more=more,
            no_ack=no_ack,
            long_dack=long_dack,
            scale60=(st.scale > 10.0),
        )
        deadlines = [m.offered_s + m.deadline_s for m in msgs if m.deadline_s is not None]
        deadline_at = min(deadlines) if deadlines else None
        self._launch_packet(
            st, seq, pkt, is_urgent, more, no_ack, deadline_at, now, backup_delay=backup_delay
        )

    def _launch_packet(
        self,
        st: _DestState,
        seq: int,
        pkt: bytes,
        is_urgent: bool,
        more: bool,
        no_ack: bool,
        deadline_at: float | None,
        now: float,
        backup_delay: float = 0.0,
    ) -> None:
        wire_bytes = len(pkt) + WIRE_HEADER_BYTES
        nic_wait = max(0.0, st.nic_free_at - now)
        self._send_wire(st, pkt, is_urgent=is_urgent)

        if not is_urgent:
            st.routine_pkts_sent += 1
            if st.last_routine_send is not None:
                sg = now - st.last_routine_send
                if sg > 0.5 * st.scale:
                    st.recent_send_gaps.append(sg)
            st.last_routine_send = now

        fec_pending = False
        if no_ack:
            rto = backup_delay if backup_delay > 0 else (DELACK_SHORT_S + 0.85) * st.scale
            delay = rto
            st.consec_noack += 1
            if not st.staggered_stream:
                st.ack_skip_cooldown = 1
            # Receiver resets its delayed-ACK timer on each NO_ACK arrival, so
            # push earlier unacked NO_ACK packets' backup timers to match.
            for prev in st.inflight.values():
                if prev.no_ack:
                    prev.next_action_at = max(prev.next_action_at, now + delay)
        else:
            st.consec_noack = 0
            if not is_urgent and st.ack_skip_cooldown > 0:
                st.ack_skip_cooldown -= 1
            rto = self._calc_rto(st, wire_bytes, is_urgent=is_urgent, more=more)
            if is_urgent and not st.fast_link and st.heavy_loss() and wire_bytes <= 80:
                fec_pending = True
                delay = nic_wait + 0.075 * st.scale
            else:
                delay = rto + (nic_wait if is_urgent else min(nic_wait, 0.5 * st.scale))
            # Sending an ACK-requesting packet will cumulatively acknowledge any
            # earlier NO_ACK packets; push their backup timer past this RTO.
            for prev in st.inflight.values():
                if prev.no_ack:
                    prev.next_action_at = max(prev.next_action_at, now + delay + 0.1 * st.scale)

        st.inflight[seq] = _InflightPkt(
            seq=seq,
            packet=pkt,
            wire_bytes=wire_bytes,
            is_urgent=is_urgent,
            more=more,
            no_ack=no_ack,
            deadline_at=deadline_at,
            first_sent=now,
            last_sent=now,
            tx_count=1,
            probe_count=0,
            rto=rto,
            next_action_at=now + delay,
            fec_pending=fec_pending,
        )

    def _drive(self, st: _DestState) -> None:
        now = self.now()

        # 1. Urgent alarms always go first (pure compact packet for fastest delivery).
        while st.urgent_queue:
            alarm_msgs = []
            total = 0
            while st.urgent_queue:
                m = st.urgent_queue[0]
                if m.size > MAX_FRAG_PAYLOAD:
                    if alarm_msgs:
                        break
                    alarm_msgs.append(st.urgent_queue.pop(0))
                    self._emit_messages(st, alarm_msgs, is_urgent=True, needs_frag=True, more=False)
                    alarm_msgs = []
                    break
                if alarm_msgs and (total + m.size > 64 or len(alarm_msgs) >= 4):
                    break
                alarm_msgs.append(st.urgent_queue.pop(0))
                total += m.size
            if alarm_msgs:
                self._emit_messages(st, alarm_msgs, is_urgent=True, needs_frag=False, more=False)

        # 2. Handle timeouts on inflight packets (urgent before routine).
        due = [p for p in st.inflight.values() if p.next_action_at <= now + 1e-9]
        due.sort(key=lambda p: (not p.is_urgent, p.seq))

        sent_probe_this_tick = False
        for p in due:
            if p.seq not in st.inflight:
                continue
            urgent_active = p.is_urgent and (p.deadline_at is None or now < p.deadline_at)
            if urgent_active:
                nic_wait = max(0.0, st.nic_free_at - now)
                self._send_wire(st, p.packet, is_urgent=True)
                p.last_sent = now
                p.tx_count += 1
                if p.fec_pending:
                    p.fec_pending = False
                else:
                    st.recent_outcomes.append(1)
                rto = self._calc_rto(st, p.wire_bytes, is_urgent=True, more=False)
                p.rto = rto
                next_delay = rto + nic_wait
                # If another retry fits before deadline_at, schedule it in time
                # to arrive before the deadline rather than ~60 ms after.
                if p.deadline_at is not None and not st.fast_link:
                    rem = p.deadline_at - now
                    one_way_guard = 0.095 * st.scale
                    if rem > one_way_guard + 0.085 * st.scale and next_delay > rem - one_way_guard:
                        next_delay = max(0.115 * st.scale + nic_wait, rem - one_way_guard)
                p.next_action_at = now + next_delay
                continue

            if p.no_ack:
                p.no_ack = False
                st.consec_noack = 0
                raw = bytearray(p.packet[:-1])
                raw[0] = (raw[0] & 0x0F) | (PKT_BATCH << 6)
                raw.append(crc8(raw))
                p.packet = bytes(raw)

            st.in_recovery = True
            st.cwnd = 1
            st.train_pending = False
            st.recent_outcomes.append(1)
            use_probe = (not st.fast_link) and (
                p.wire_bytes >= PROBE_WIRE_THRESHOLD or p.tx_count >= 2
            )

            if use_probe:
                p.waiting_probe = True
                if not sent_probe_this_tick and now >= st.probe_inflight_until - 1e-9:
                    highest = max(st.inflight)
                    probe_pkt = encode_probe(highest, urgent=False)
                    self._send_wire(st, probe_pkt, is_urgent=False)
                    sent_probe_this_tick = True
                    st.consec_probe_misses += 1
                    p.probe_count += 1
                    base_probe_rto = max(
                        self._pred_rtt(st, 32) + max(0.20 * st.scale, 3.0 * st.rttvar),
                        0.55 * st.scale,
                    )
                    backoff = base_probe_rto * (1.8 ** min(st.consec_probe_misses - 1, 3))
                    delay = min(backoff, 2.0 * st.scale)
                    st.probe_inflight_until = now + delay
                    for q in st.inflight.values():
                        if not (q.is_urgent and (q.deadline_at is None or now < q.deadline_at)):
                            q.waiting_probe = True
                            q.next_action_at = max(q.next_action_at, st.probe_inflight_until)
                else:
                    p.next_action_at = max(now + 0.15 * st.scale, st.probe_inflight_until)
            else:
                self._send_wire(st, p.packet, is_urgent=False)
                p.last_sent = now
                p.tx_count += 1
                p.rto = min(p.rto * 1.8, 2.0 * st.scale)
                p.next_action_at = now + p.rto

        # 3. Flush ready routine batches if window and NIC pacing permit.
        while (
            st.routine_queue
            and self._active_inflight_count(st) < st.cwnd
            and not st.in_recovery
        ):
            flush_at = self._routine_flush_at(st)
            if flush_at is None or flush_at > now + 1e-9:
                break
            if now + 1e-9 < st.nic_free_at and not st.fast_link:
                break
            batch, needs_frag = self._pop_routine_batch(st)
            if not batch:
                break
            will_send_more = (
                not needs_frag
                and not st.fast_link
                and bool(st.routine_queue)
                and (self._active_inflight_count(st) + 1 < st.cwnd)
            )
            st.train_pending = will_send_more
            if not needs_frag and not will_send_more:
                no_ack, long_dack, backup_delay = self._can_defer_ack(st)
            else:
                no_ack, long_dack, backup_delay = False, False, 0.0
            self._emit_messages(
                st,
                batch,
                is_urgent=False,
                needs_frag=needs_frag,
                more=will_send_more,
                no_ack=no_ack,
                long_dack=long_dack,
                backup_delay=backup_delay,
            )

        if not st.routine_queue:
            st.train_pending = False

        self._rearm_timer(st)

    def on_timer(self, name):
        if name.startswith("drv:"):
            dst = name[4:]
            st = self._dests.get(dst)
            if st is not None:
                self._drive(st)

    def on_datagram(self, data, addr):
        if len(data) < 3 or crc8(data[:-1]) != data[-1]:
            return
        b0 = data[0]
        if (b0 >> 6) != PKT_ACK:
            return

        body = data[:-1]
        has_sack = bool(b0 & ACK_FLAG_SACK)
        is_probe_reply = bool(b0 & ACK_FLAG_PROBE_REPLY)
        pace_level = (b0 >> 2) & 0x03
        active_buoys = (b0 & 0x03) + 1

        try:
            expected_seq, off = decode_varint(body, 1)
            sack_mask = 0
            if has_sack:
                sack_mask, off = decode_varint(body, off)
        except ValueError:
            return

        dst = None
        for name, peer_addr in self.peers.items():
            if peer_addr == addr:
                dst = name
                break
        if dst is None:
            return
        st = self._dests.get(dst)
        if st is None:
            return

        now = self.now()
        st.pace_level = pace_level
        st.active_buoys = active_buoys
        st.consec_probe_misses = 0
        st.probe_inflight_until = 0.0

        acked_seqs = []
        highest_acked = -1
        for seq in list(st.inflight):
            if seq < expected_seq:
                acked_seqs.append(seq)
            elif seq > expected_seq and has_sack:
                bit = seq - expected_seq - 1
                if bit >= 0 and ((sack_mask >> bit) & 1):
                    acked_seqs.append(seq)

        for seq in sorted(acked_seqs):
            p = st.inflight.pop(seq)
            if seq > highest_acked:
                highest_acked = seq
            if p.tx_count == 1 and p.probe_count == 0:
                st.recent_outcomes.append(0)
                if not p.more and not p.no_ack and not is_probe_reply:
                    self._update_rtt(st, now - p.first_sent, p.wire_bytes)

        if not st.inflight:
            st.in_recovery = False
            st.consec_noack = 0
            st.cwnd = 8 if st.fast_link else 2

        if is_probe_reply and st.inflight:
            missing = sorted(st.inflight.values(), key=lambda p: (not p.is_urgent, p.seq))
            for p in missing[:1]:
                if p.waiting_probe or (now - p.last_sent) >= self._pred_rtt(st, p.wire_bytes) * 0.5:
                    self._send_wire(st, p.packet, is_urgent=p.is_urgent)
                    p.last_sent = now
                    p.tx_count += 1
                    p.no_ack = False
                    p.waiting_probe = False
                    rto = self._calc_rto(st, p.wire_bytes, is_urgent=p.is_urgent, more=False)
                    p.rto = rto
                    p.next_action_at = now + rto
        elif highest_acked >= 0 and st.inflight:
            for p in sorted(st.inflight.values(), key=lambda x: x.seq):
                if p.seq < highest_acked and not p.fast_retxed:
                    if p.no_ack or (now - p.last_sent) >= self._pred_rtt(st, p.wire_bytes) * 0.65:
                        if p.no_ack:
                            raw = bytearray(p.packet[:-1])
                            raw[0] = (raw[0] & 0x0F) | (PKT_BATCH << 6)
                            raw.append(crc8(raw))
                            p.packet = bytes(raw)
                            p.no_ack = False
                            st.consec_noack = 0
                            st.recent_outcomes.append(1)
                        self._send_wire(st, p.packet, is_urgent=p.is_urgent)
                        p.last_sent = now
                        p.tx_count += 1
                        p.fast_retxed = True
                        p.waiting_probe = False
                        rto = self._calc_rto(st, p.wire_bytes, is_urgent=p.is_urgent, more=False)
                        p.rto = rto
                        p.next_action_at = now + rto
                        break

        self._drive(st)


class _PeerRxState:
    def __init__(self, addr: tuple[str, int]):
        self.addr = addr
        self.expected_seq = 0
        self.received_ooo: set[int] = set()
        self.frags: dict[int, tuple[int, dict[int, bytes]]] = {}
        self.last_seen = 0.0
        self.delack_count = 0


class SensorReceiver(Receiver):
    def on_start(self):
        self._peers_rx: dict[tuple[str, int], _PeerRxState] = {}
        self._addr_by_key: dict[str, tuple[str, int]] = {}
        self._recent_rx: deque[tuple[float, int]] = deque()
        self._recent_rx_bytes = 0

    def _peer_rx(self, addr: tuple[str, int]) -> _PeerRxState:
        st = self._peers_rx.get(addr)
        if st is None:
            st = _PeerRxState(addr)
            self._peers_rx[addr] = st
            self._addr_by_key[f"{addr[0]}:{addr[1]}"] = addr
        return st

    def _gateway_hints(self, now: float) -> tuple[int, int]:
        window_s = 1.0
        while self._recent_rx and (now - self._recent_rx[0][0]) > window_s:
            _, n = self._recent_rx.popleft()
            self._recent_rx_bytes -= n

        active = sum(1 for p in self._peers_rx.values() if (now - p.last_seen) <= 10.0)
        active = max(1, min(4, active))

        pace = 0
        if active >= 2:
            if self._recent_rx_bytes > 1800:
                pace = 3
            elif self._recent_rx_bytes > 1300:
                pace = 2
            elif self._recent_rx_bytes > 900:
                pace = 1
        return pace, active

    def _sack_mask(self, st: _PeerRxState) -> int:
        mask = 0
        base = st.expected_seq + 1
        for s in st.received_ooo:
            bit = s - base
            if 0 <= bit < 64:
                mask |= 1 << bit
        return mask

    def _send_ack(self, st: _PeerRxState, is_probe_reply: bool) -> None:
        now = self.now()
        timer_name = f"dack:{st.addr[0]}:{st.addr[1]}"
        self.cancel_timer(timer_name)
        st.delack_count = 0
        pace, active = self._gateway_hints(now)
        ack = encode_ack(
            expected_seq=st.expected_seq,
            sack_mask=self._sack_mask(st),
            is_probe_reply=is_probe_reply,
            pace_level=pace,
            active_buoys=active,
        )
        self.send_datagram(ack, to=st.addr)

    def _deliver_once(self, msg_id: int, payload: bytes) -> None:
        if not self.delivered(msg_id):
            self.deliver(msg_id, payload)

    def _record_seq(self, st: _PeerRxState, seq: int) -> bool:
        if seq < st.expected_seq or seq in st.received_ooo:
            return True
        if seq == st.expected_seq:
            st.expected_seq += 1
            while st.expected_seq in st.received_ooo:
                st.received_ooo.remove(st.expected_seq)
                st.expected_seq += 1
        else:
            st.received_ooo.add(seq)
        return False

    def on_datagram(self, data, addr):
        if len(data) < 3 or crc8(data[:-1]) != data[-1]:
            return
        now = self.now()
        st = self._peer_rx(addr)
        st.last_seen = now
        wire = len(data) + WIRE_HEADER_BYTES
        self._recent_rx.append((now, wire))
        self._recent_rx_bytes += wire

        body = data[:-1]
        b0 = body[0]
        pkt_type = b0 >> 6

        if pkt_type == PKT_PROBE:
            self._send_ack(st, is_probe_reply=True)
            return

        if pkt_type not in (PKT_BATCH, PKT_BATCH_NOACK):
            return

        no_ack = pkt_type == PKT_BATCH_NOACK
        if no_ack:
            urgent = False
            more = False
            rx_scale = 60.0 if (b0 & NOACK_FLAG_SCALE60) else 1.0
            dack_delay = (DELACK_LONG_S if (b0 & NOACK_FLAG_LONG) else DELACK_SHORT_S) * rx_scale
        else:
            urgent = bool(b0 & FLAG_URGENT)
            more = bool(b0 & FLAG_MORE)
            dack_delay = DELACK_TRAIN_S
        mode = (b0 >> 2) & 0x03
        hint = b0 & 0x03

        try:
            seq, off = decode_varint(body, 1)
            if mode == MODE_FRAG:
                msg_id, off = decode_varint(body, off)
                total_frags, off = decode_varint(body, off)
                frag_idx, off = decode_varint(body, off)
                chunk = body[off:]
                if total_frags <= 0 or frag_idx >= total_frags:
                    return
                if not self.delivered(msg_id):
                    entry = st.frags.get(msg_id)
                    if entry is None:
                        entry = (total_frags, {})
                        st.frags[msg_id] = entry
                    entry[1][frag_idx] = chunk
                    if len(entry[1]) == entry[0]:
                        full = b"".join(entry[1][i] for i in range(entry[0]))
                        del st.frags[msg_id]
                        self._deliver_once(msg_id, full)
            else:
                count, off = _decode_count_hint(hint, body, off)
                if count <= 0:
                    return
                base_id, off = decode_varint(body, off)
                ids = [base_id]
                if mode == MODE_CONTIG_UNIFORM:
                    for i in range(1, count):
                        ids.append(base_id + i)
                    rem = body[off:]
                    if len(rem) % count != 0:
                        return
                    step = len(rem) // count
                    for i, mid in enumerate(ids):
                        self._deliver_once(mid, rem[i * step : (i + 1) * step])
                elif mode == MODE_DELTA_UNIFORM:
                    prev = base_id
                    for _ in range(1, count):
                        d, off = decode_varint(body, off)
                        prev = prev + 1 + d
                        ids.append(prev)
                    rem = body[off:]
                    if len(rem) % count != 0:
                        return
                    step = len(rem) // count
                    for i, mid in enumerate(ids):
                        self._deliver_once(mid, rem[i * step : (i + 1) * step])
                else:
                    prev = base_id
                    for _ in range(1, count):
                        d, off = decode_varint(body, off)
                        prev = prev + 1 + d
                        ids.append(prev)
                    lens = []
                    for _ in range(count - 1):
                        ln, off = decode_varint(body, off)
                        lens.append(ln)
                    pos = off
                    for i in range(count - 1):
                        ln = lens[i]
                        if pos + ln > len(body):
                            return
                        self._deliver_once(ids[i], body[pos : pos + ln])
                        pos += ln
                    self._deliver_once(ids[-1], body[pos:])
        except ValueError:
            return

        is_dup = self._record_seq(st, seq)

        if urgent or is_dup or st.received_ooo:
            self._send_ack(st, is_probe_reply=False)
        elif no_ack:
            if st.delack_count >= 1:
                self._send_ack(st, is_probe_reply=False)
            else:
                st.delack_count += 1
                self.set_timer(f"dack:{addr[0]}:{addr[1]}", dack_delay)
        elif not more or st.delack_count >= 1:
            self._send_ack(st, is_probe_reply=False)
        else:
            st.delack_count += 1
            self.set_timer(f"dack:{addr[0]}:{addr[1]}", dack_delay)

    def on_timer(self, name):
        if name.startswith("dack:"):
            addr = self._addr_by_key.get(name[5:])
            if addr is not None:
                st = self._peers_rx.get(addr)
                if st is not None:
                    self._send_ack(st, is_probe_reply=False)


SENDER, RECEIVER = SensorSender, SensorReceiver
