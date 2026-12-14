#!/usr/bin/env python3
"""
Stage 2: turn raw 802.11 EAPOL frames (captured by the ESP32) into a
hashcat -m 22000 (.hc22000) line, with no external tools.

Usage:
    python wpa_to_hc22000.py <frames.hex> <SSID> <out.hc22000>

It parses the handshake, pulls the ANonce from M1 and the SNonce+MIC from
M2, zeroes the MIC inside the M2 EAPOL blob (because hashcat recomputes it),
and writes:  WPA*02*MIC*AP*CLIENT*ESSID_hex*ANONCE*EAPOL_M2*MESSAGEPAIR
"""
import sys


def read_frames(path):
    frames = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if len(line) % 2:
                line = line[:-1]          # drop a stray half-byte
            frames.append(bytes.fromhex(line))
    return frames


def get_eapol(fr):
    """Return (a1,a2,a3,eapol_bytes) if this is an 802.11 data frame
    carrying EAPOL (ethertype 0x888E), else None."""
    if len(fr) < 24:
        return None
    ftype = (fr[0] >> 2) & 0x3
    fsub = (fr[0] >> 4) & 0xF
    if ftype != 2:                        # 2 == data frame
        return None
    hdr = 24
    if fsub & 0x08:                       # QoS data has 2 extra header bytes
        hdr += 2
    if len(fr) < hdr + 8:
        return None
    llc = fr[hdr:hdr + 8]
    if llc[0] != 0xAA or llc[1] != 0xAA or llc[2] != 0x03:
        return None
    if (llc[6] << 8 | llc[7]) != 0x888E:
        return None
    return fr[4:10], fr[10:16], fr[16:22], fr[hdr + 8:]


def parse_key(e):
    """Parse an 802.1X EAPOL-Key frame. Offsets inside the body:
    descriptor(1) keyinfo(2) keylen(2) replay(8) nonce(32) iv(16)
    rsc(8) id(8) mic(16) keydatalen(2) keydata(..)"""
    if len(e) < 4:
        return None
    length = (e[2] << 8) | e[3]
    total = e[:4 + length]
    body = total[4:]
    if len(body) < 95:
        return None
    keyinfo = (body[1] << 8) | body[2]
    nonce = body[13:45]
    mic = body[77:93]
    return {
        'keyinfo': keyinfo,
        'nonce': nonce,
        'mic': mic,
        'total': total,
        'mic_off_in_total': 4 + 77,       # == 81
        'mic_set': bool(keyinfo & 0x0100),
        'ack': bool(keyinfo & 0x0080),
    }


def parsed_messages(frames):
    """Parse every EAPOL-Key message out of a list of raw 802.11 frames,
    in capture order, each annotated with its a1/a2 addresses."""
    msgs = []
    for fr in frames:
        got = get_eapol(fr)
        if not got:
            continue
        a1, a2, a3, eapol = got
        k = parse_key(eapol)
        if k:
            k['a1'], k['a2'] = a1, a2
            msgs.append(k)
    return msgs


def ordered_pair(msgs):
    """Return (M1, M2) that belong to the SAME four-way handshake: an M1
    (Ack, no MIC, from the AP) followed in capture order by the next M2
    (MIC, no Ack, from the client) for the same AP/client pair.

    Pairing by order + address — not just "first M1, first M2" — matters
    because a client that retries connecting produces several handshakes,
    each restarting the replay counter at 1. Picking an M1 and an M2 from
    different attempts yields an ANonce/SNonce that never verify, so the
    hash is uncrackable even with the right password. Returns (None, None)
    when no in-order pair exists (an incomplete or mismatched capture)."""
    pending_m1 = None
    for m in msgs:
        if m['ack'] and not m['mic_set']:          # M1 from AP
            pending_m1 = m
        elif m['mic_set'] and not m['ack'] and pending_m1 is not None:
            if m['a1'] == pending_m1['a2'] and m['a2'] == pending_m1['a1']:
                return pending_m1, m               # M2 answering that M1
    return None, None


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(1)
    infile, essid, outfile = sys.argv[1], sys.argv[2], sys.argv[3]

    msgs = parsed_messages(read_frames(infile))
    m1, m2 = ordered_pair(msgs)
    if not m1 or not m2:
        has1 = any(m['ack'] and not m['mic_set'] for m in msgs)
        has2 = any(m['mic_set'] and not m['ack'] for m in msgs)
        print(f"ERROR: no matched M1->M2 pair from one handshake "
              f"({len(msgs)} EAPOL msgs; M1 seen={has1}, M2 seen={has2}). "
              f"Re-capture during a single clean reconnect.")
        sys.exit(2)

    mac_ap = m2['a1']                      # client->AP frame: addr1 = AP
    mac_cl = m2['a2']
    anonce = m1['nonce']
    mic = m2['mic']

    eapol = bytearray(m2['total'])         # zero the MIC field for hashcat
    off = m2['mic_off_in_total']
    for i in range(16):
        eapol[off + i] = 0

    line = "WPA*02*{mic}*{ap}*{cl}*{essid}*{anonce}*{eapol}*00".format(
        mic=mic.hex(), ap=mac_ap.hex(), cl=mac_cl.hex(),
        essid=essid.encode().hex(), anonce=anonce.hex(),
        eapol=bytes(eapol).hex())

    with open(outfile, 'w') as f:
        f.write(line + "\n")

    print("OK - wrote", outfile)
    print("  SSID   :", essid)
    print("  AP MAC :", ':'.join(f'{b:02x}' for b in mac_ap))
    print("  Client :", ':'.join(f'{b:02x}' for b in mac_cl))
    print("  ANonce :", anonce.hex())
    print("  MIC    :", mic.hex())
    print("\nhashcat line:")
    print(line)


if __name__ == "__main__":
    main()
