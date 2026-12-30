(() => {
  "use strict";

  const hex = s => s.replace(/\s+/g, "").match(/../g).map(h => parseInt(h, 16));
  const ascii = s => [...s].map(c => c.charCodeAt(0));

  function ipv4Checksum(h) {
    let sum = 0;
    for (let i = 0; i < h.length; i += 2) sum += (h[i] << 8) | h[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
  }

  function ipv4(proto, ttl, id, payloadLen, src, dst) {
    const total = 20 + payloadLen;
    const h = [0x45, 0x00, total >> 8, total & 255, id >> 8, id & 255, 0x40, 0x00,
               ttl, proto, 0, 0, ...src, ...dst];
    const c = ipv4Checksum(h);
    h[10] = c >> 8; h[11] = c & 255;
    return h;
  }

  const SRC4 = [192, 0, 2, 10], DST4 = [198, 51, 100, 7];

  function synFrame() {
    const tcp = hex(
      "c93a 01bb 6a1f03c2 00000000 a002 faf0 9c41 0000" +
      "020405b4 0402 080a 3e0d71a4 00000000 01 030307");
    return hex("3c22fb914e07 a483e71d52c9 0800")
      .concat(ipv4(6, 64, 0x1c46, tcp.length, SRC4, DST4), tcp);
  }

  function dnsFrame() {
    const dns = hex("3a7e 0100 0001 0000 0000 0000")
      .concat([7], ascii("example"), [3], ascii("org"), [0], hex("0001 0001"));
    const udpLen = 8 + dns.length;
    const udp = hex("d431 0035").concat([udpLen >> 8, udpLen & 255], hex("7f2e"), dns);
    const ip6 = hex("600a3f1c").concat([udpLen >> 8, udpLen & 255, 17, 64],
      hex("20010db8000000000000000000000010"), hex("20010db8000000000000000000000053"));
    return hex("001a2b3c4d5e 525400123456 8100 0078 86dd").concat(ip6, udp);
  }

  function pingFrame() {
    const icmp = hex("0800 f7a1 0001 0007").concat(ascii("ping"));
    const f = hex("3c22fb914e07 a483e71d52c9 0800")
      .concat(ipv4(1, 64, 0x51b0, icmp.length, SRC4, DST4), icmp);
    while (f.length < 60) f.push(0);  // the NIC pads anything shorter than 60 bytes
    return f;
  }

  const FRAMES = { syn: synFrame(), dns: dnsFrame(), ping: pingFrame() };

  // Same checks, same order and same reason codes as cpp/src/decode.cpp.

  class Reader {
    constructor(d) { this.d = d; this.p = 0; }
    rem() { return this.d.length - this.p; }
    u8() { return this.d[this.p++]; }
    u16() { const v = (this.d[this.p] << 8) | this.d[this.p + 1]; this.p += 2; return v; }
    u32() { return ((this.u16() << 16) >>> 0) + this.u16(); }
    skip(n) { if (this.rem() < n) return false; this.p += n; return true; }
  }

  const h2 = n => n.toString(16).padStart(2, "0");
  const h4 = n => "0x" + n.toString(16).padStart(4, "0");
  const mac = (d, o) => d.slice(o, o + 6).map(h2).join(":");
  const ip4 = (d, o) => d.slice(o, o + 4).join(".");
  function ip6(d, o) {
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((d[o + i] << 8) | d[o + i + 1]).toString(16));
    let best = [-1, 0];
    for (let i = 0; i < 8; i++) {
      let j = i;
      while (j < 8 && g[j] === "0") j++;
      if (j - i > best[1]) best = [i, j - i];
    }
    if (best[1] < 2) return g.join(":");
    return g.slice(0, best[0]).join(":") + "::" + g.slice(best[0] + best[1]).join(":");
  }
  const TCP_FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
  const tcpFlags = f => TCP_FLAGS.filter((_, i) => f & (1 << i)).join(" ") || "none";
  const ETHERTYPES = { 0x0800: "IPv4", 0x86dd: "IPv6", 0x8100: "802.1Q", 0x88a8: "802.1ad", 0x0806: "ARP" };
  const PROTOS = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" };
  const PORTS = { 53: "dns", 80: "http", 443: "https" };
  const port = p => p + (PORTS[p] ? " <i>" + PORTS[p] + "</i>" : "");

  function decode(cap, wire) {
    const out = { status: "ok", reason: "none", fields: [], stop: 0, end: 0, payload: null };
    const r = new Reader(cap);
    const fail = (s, why) => { out.status = s; out.reason = why; };
    const field = (layer, k, off, len, v, skip) =>
      out.fields.push({ layer, k, off, len: Math.max(0, Math.min(len, cap.length - off)), v, skip: !!skip });

    run();
    out.stop = r.p;
    return out;

    function run() {
      if (cap.length > wire) return fail("malformed", "capture_exceeds_wire_length");
      if (!r.skip(12) || r.rem() < 2) return fail("truncated", "ethernet_truncated");
      field("eth", "destination", 0, 6, mac(cap, 0));
      field("eth", "source", 6, 6, mac(cap, 6));
      let et = r.u16();
      field("eth", "ethertype", 12, 2, h4(et) + " <i>" + (ETHERTYPES[et] || "?") + "</i>");

      let vlans = 0;
      while (et === 0x8100 || et === 0x88a8) {
        if (vlans === 2) return fail("unsupported", "vlan_depth_exceeded");
        if (r.rem() < 4) return fail("truncated", "vlan_truncated");
        const at = r.p, tci = r.u16();
        vlans++;
        field("vlan", "vlan id", at, 2, (tci & 0x0fff) + " <i>pcp " + (tci >> 13) + "</i>");
        et = r.u16();
        field("vlan", "ethertype", at + 2, 2, h4(et) + " <i>" + (ETHERTYPES[et] || "?") + "</i>");
      }

      if (et === 0x0800) return ipv4(r.p);
      if (et === 0x86dd) return ipv6(r.p);
      return fail("unsupported", "ethertype_unsupported");
    }

    function ipv4(l2) {
      if (r.rem() < 20) return fail("truncated", "ipv4_truncated");
      const vihl = r.u8();
      field("ip", "version / ihl", l2, 1, (vihl >> 4) + " / " + ((vihl & 15) * 4) + " bytes");
      if (vihl >> 4 !== 4) return fail("malformed", "ipv4_bad_version");
      const hdr = (vihl & 15) << 2;
      if (hdr < 20) return fail("malformed", "ipv4_bad_header_length");
      r.skip(1);
      field("ip", "dscp / ecn", l2 + 1, 1, "skipped", true);
      const total = r.u16();
      field("ip", "total length", l2 + 2, 2, total + " bytes");
      const id = r.u16();
      field("ip", "id", l2 + 4, 2, h4(id));
      const fo = r.u16();
      const mf = (fo & 0x2000) !== 0, off = fo & 0x1fff;
      field("ip", "flags / offset", l2 + 6, 2, [fo & 0x4000 ? "DF" : "", mf ? "MF" : ""].filter(Boolean).join(" ") + (fo & 0x6000 ? " " : "") + "+" + off * 8);
      const ttl = r.u8();
      field("ip", "ttl", l2 + 8, 1, String(ttl));
      const proto = r.u8();
      field("ip", "protocol", l2 + 9, 1, proto + " <i>" + (PROTOS[proto] || "?") + "</i>");
      r.skip(2);
      field("ip", "checksum", l2 + 10, 2, "not verified <i>offload</i>", true);
      field("ip", "source", l2 + 12, 4, ip4(cap, l2 + 12)); r.skip(4);
      field("ip", "destination", l2 + 16, 4, ip4(cap, l2 + 16)); r.skip(4);

      if (total < hdr || l2 + total > wire) return fail("malformed", "ipv4_bad_total_length");
      out.end = l2 + total;
      if (hdr > 20) field("ip", "options", l2 + 20, hdr - 20, "skipped", true);
      if (!r.skip(hdr - 20)) return fail("truncated", "ipv4_truncated");

      const frag = mf || off !== 0;
      if (frag && off !== 0) return;  // later fragments carry no transport header
      transport(proto, total - hdr, frag, "ipv4");
    }

    function ipv6(l2) {
      if (r.rem() < 40) return fail("truncated", "ipv6_truncated");
      const v = cap[l2] >> 4;
      r.u8();
      field("ip", "version", l2, 1, String(v));
      if (v !== 6) return fail("malformed", "ipv6_bad_version");
      r.skip(3);
      const flow = ((cap[l2 + 1] & 15) << 16) | (cap[l2 + 2] << 8) | cap[l2 + 3];
      field("ip", "flow label", l2 + 1, 3, "0x" + flow.toString(16).padStart(5, "0"), true);
      let left = r.u16();
      field("ip", "payload length", l2 + 4, 2, left + " bytes");
      let next = r.u8();
      field("ip", "next header", l2 + 6, 1, next + " <i>" + (PROTOS[next] || "") + "</i>");
      field("ip", "hop limit", l2 + 7, 1, String(r.u8()));
      field("ip", "source", l2 + 8, 16, ip6(cap, l2 + 8)); r.skip(16);
      field("ip", "destination", l2 + 24, 16, ip6(cap, l2 + 24)); r.skip(16);

      if (left === 0 && next === 0) return fail("unsupported", "ipv6_jumbogram");
      if (l2 + 40 + left > wire) return fail("malformed", "ipv6_bad_payload_length");
      out.end = l2 + 40 + left;

      let frag = false, first = false;
      for (let n = 0; ; n++) {
        const generic = next === 0 || next === 43 || next === 60;
        if (!generic && next !== 44) break;
        if (n === 8) return fail("unsupported", "ipv6_extension_chain_too_long");
        if (left < 2) return fail("malformed", "ipv6_extension_malformed");
        if (r.rem() < 2) return fail("truncated", "ipv6_extension_truncated");
        const at = r.p, following = r.u8(), lf = r.u8();
        const len = generic ? (lf + 1) * 8 : 8;
        if (len > left) return fail("malformed", "ipv6_extension_malformed");
        if (r.rem() < len - 2) return fail("truncated", "ipv6_extension_truncated");
        if (next === 44) {
          const of = r.u16(); r.u32();
          const o = of >> 3;
          frag = o !== 0 || (of & 1) !== 0;
          first = frag && o === 0;
          field("ip", "fragment hdr", at, 8, "+" + o * 8 + (of & 1 ? " M" : ""));
        } else {
          r.skip(len - 2);
          field("ip", "ext header " + next, at, len, len + " bytes", true);
        }
        left -= len;
        next = following;
      }
      if (frag && !first) return;
      transport(next, left, frag, "ipv6");
    }

    function transport(proto, declared, frag, net) {
      const at = r.p;
      const exceeds = why => fail("malformed", frag ? "tiny_fragment" : why);
      const icmp = (proto === 1 && net === "ipv4") || (proto === 58 && net === "ipv6");

      if (proto === 6) {
        if (declared < 20) return exceeds("transport_exceeds_datagram");
        if (r.rem() < 20) return fail("truncated", "tcp_truncated");
        field("l4", "source port", at, 2, port(r.u16()));
        field("l4", "dest port", at + 2, 2, port(r.u16()));
        field("l4", "sequence", at + 4, 4, String(r.u32()));
        field("l4", "ack", at + 8, 4, String(r.u32()));
        const hdr = (r.u8() >> 4) << 2;
        field("l4", "data offset", at + 12, 1, hdr + " bytes");
        const flags = r.u8();
        field("l4", "flags", at + 13, 1, tcpFlags(flags));
        field("l4", "window", at + 14, 2, String(r.u16()));
        if (hdr < 20) return fail("malformed", "tcp_bad_data_offset");
        if (hdr > declared) return exceeds("tcp_bad_data_offset");
        field("l4", "checksum / urg", at + 16, 4, "skipped", true);
        if (hdr > 20) field("l4", "options", at + 20, hdr - 20, (hdr - 20) + " bytes, skipped", true);
        // 16 bytes read so far, the rest of the header is skipped
        if (!r.skip(hdr - 16)) return fail("truncated", "tcp_truncated");
        out.payload = declared - hdr;
        return;
      }

      if (proto === 17) {
        if (declared < 8) return exceeds("transport_exceeds_datagram");
        if (r.rem() < 8) return fail("truncated", "udp_truncated");
        field("l4", "source port", at, 2, port(r.u16()));
        field("l4", "dest port", at + 2, 2, port(r.u16()));
        const len = r.u16();
        field("l4", "length", at + 4, 2, len + " bytes");
        if (len < 8) return fail("malformed", "udp_bad_length");
        if (frag) { out.payload = declared - 8; }
        else {
          if (len > declared) return fail("malformed", "udp_bad_length");
          out.payload = len - 8;
        }
        // the checksum sits inside the 8 bytes but the decoder never reads it
        field("l4", "checksum", at + 6, 2, "skipped", true);
        return;
      }

      if (icmp) {
        if (declared < 4) return exceeds("transport_exceeds_datagram");
        if (r.rem() < 4) return fail("truncated", "icmp_truncated");
        const t = r.u8(), c = r.u8();
        field("l4", "type / code", at, 2, t + " / " + c + (t === 8 ? " <i>echo request</i>" : ""));
        field("l4", "checksum", at + 2, 2, "skipped", true);
        out.payload = declared - 4;
      }
    }
  }

  const $ = id => document.getElementById(id);
  const hexEl = $("hex"), treeEl = $("tree"), verdictEl = $("verdict"), announceEl = $("announce");
  const snap = $("snap"), snapv = $("snapv"), panel = $("bench-panel");
  const tabs = [...document.querySelectorAll("[data-pkt]")];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const LAYER_NAMES = { eth: "Ethernet II", vlan: "802.1Q tag", ip: "", l4: "", data: "Payload" };
  const LAYER_WORDS = { eth: "Ethernet", vlan: "802.1Q", ip: "IP", l4: "transport", data: "payload", pad: "padding" };

  const S = {
    key: "syn", bytes: [], wire: 0, caplen: 0, mutated: new Set(),
    reveal: Infinity, shown: new Set(), hot: -1, result: null, focus: 0, spoken: "",
    tally: { frames: 0, ok: 0, truncated: 0, malformed: 0, unsupported: 0 },
  };

  const cols = () => (matchMedia("(max-width: 620px)").matches ? 8 : 16);

  function selectTab(key) {
    for (const b of tabs) {
      const on = b.dataset.pkt === key;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      if (on) panel.setAttribute("aria-labelledby", b.id);
    }
  }

  function load(key, animate) {
    S.key = key;
    S.bytes = FRAMES[key].slice();
    S.wire = S.bytes.length;
    S.caplen = S.wire;
    S.focus = Math.min(S.focus, S.wire - 1);
    S.mutated.clear();
    S.shown.clear();
    snap.max = S.wire;
    snap.value = S.wire;
    selectTab(key);
    S.reveal = animate && !reduced.matches ? 0 : Infinity;
    update(false);
    if (S.reveal === 0) play();
  }

  let raf = 0;
  function play() {
    cancelAnimationFrame(raf);
    let last = performance.now();
    const step = now => {
      S.reveal += (now - last) / 26;  // about 38 bytes a second
      last = now;
      paint();
      if (S.reveal < S.wire + 1) raf = requestAnimationFrame(step);
      else { S.reveal = Infinity; paint(); }
    };
    raf = requestAnimationFrame(step);
  }

  function update(count) {
    S.result = decode(S.bytes.slice(0, S.caplen), S.wire);
    if (count) {
      S.tally.frames++;
      S.tally[S.result.status]++;
    }
    paint();
  }

  function classify(i) {
    const R = S.result;
    if (i >= S.caplen) return "gone";
    for (let f = 0; f < R.fields.length; f++) {
      const x = R.fields[f];
      if (i >= x.off && i < x.off + x.len) return x.layer + (x.skip ? " skip" : "");
    }
    if (R.status !== "ok") return i >= R.stop ? "unread" : "";
    if (R.end && i >= R.end) return "pad";
    return "data";
  }

  function fieldAt(i) {
    const F = S.result.fields;
    for (let f = 0; f < F.length; f++) if (i >= F[f].off && i < F[f].off + F[f].len) return f;
    return -1;
  }

  function byteLabel(i, c) {
    if (c === "gone") return "byte " + i + ", cut off";
    const f = fieldAt(i);
    const what = f >= 0 ? S.result.fields[f].k : c === "unread" ? "not read" : LAYER_WORDS[c] || "";
    return "byte " + i + ", " + h2(S.bytes[i]) + (what ? ", " + what : "");
  }

  function paint() {
    const R = S.result, n = cols();
    const hadFocus = hexEl.contains(document.activeElement);
    snapv.textContent = S.caplen + " of " + S.wire + " bytes";

    let html = "";
    for (let row = 0; row < S.wire; row += n) {
      html += '<div class="row"><span class="off">' + row.toString(16).padStart(4, "0") +
              '</span><span class="cells' + (n === 8 ? " c8" : "") + '">';
      let txt = "";
      for (let i = row; i < row + n; i++) {
        if (i >= S.wire) { html += "<span></span>"; continue; }
        const c = classify(i);
        let cls = "b " + c;
        if (i < S.reveal) cls += " seen";
        if (Math.floor(S.reveal) === i) cls += " head";
        if (S.mutated.has(i)) cls += " mut";
        if (R.status !== "ok" && i === R.stop && i < S.caplen && S.reveal === Infinity) cls += " stop";
        if (S.hot >= 0 && fieldAt(i) === S.hot) cls += " hot";
        const v = i < S.caplen ? h2(S.bytes[i]) : "··";
        html += '<span class="' + cls + '" data-i="' + i + '" role="button" tabindex="' + (i === S.focus ? 0 : -1) +
                '" aria-label="' + byteLabel(i, c) + '"' + (i >= S.caplen ? ' aria-disabled="true"' : "") + ">" + v + "</span>";
        const ch = S.bytes[i];
        txt += i >= S.caplen ? " " : ch > 31 && ch < 127 ? String.fromCharCode(ch) : "·";
      }
      html += '</span><span class="ascii" aria-hidden="true">' + txt.replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</span></div>";
    }
    hexEl.innerHTML = html;
    if (hadFocus) hexEl.querySelector('[data-i="' + S.focus + '"]').focus();

    const groups = [];
    R.fields.forEach((f, idx) => {
      if (f.off >= S.reveal) return;
      let g = groups[groups.length - 1];
      if (!g || g.layer !== f.layer) groups.push(g = { layer: f.layer, items: [] });
      g.items.push([f, idx]);
    });
    const net = R.fields.some(f => f.k === "flow label") ? "IPv6" : "IPv4";
    const l4 = { 6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6" };
    const protoField = R.fields.find(f => f.k === "protocol" || f.k === "next header");
    const l4name = protoField ? l4[parseInt(protoField.v, 10)] || "Transport" : "Transport";

    let t = "";
    for (const g of groups) {
      const title = g.layer === "ip" ? net : g.layer === "l4" ? l4name : LAYER_NAMES[g.layer];
      t += '<div class="layer ' + g.layer + '"><p class="layer-t">' + title + "</p>";
      for (const [f, idx] of g.items) {
        const fresh = S.reveal !== Infinity && !S.shown.has(idx);
        S.shown.add(idx);
        t += '<div class="fld' + (f.skip ? " skip" : "") + (idx === S.hot ? " hot" : "") + (fresh ? " new" : "") +
             '" data-f="' + idx + '"><span class="k">' + f.k + '</span><span class="v">' + f.v + "</span></div>";
      }
      t += "</div>";
    }
    if (S.reveal === Infinity && R.status === "ok" && R.payload !== null) {
      const pad = R.end && S.wire > R.end ? S.wire - R.end : 0;
      t += '<div class="layer data"><p class="layer-t">Payload</p>' +
           '<div class="fld"><span class="k">length</span><span class="v">' + R.payload + " bytes <i>from header fields</i></span></div>" +
           (pad ? '<div class="fld"><span class="k">padding</span><span class="v">' + pad + " bytes <i>not counted</i></span></div>" : "") +
           "</div>";
    }
    treeEl.innerHTML = t;

    if (S.reveal !== Infinity) {
      verdictEl.innerHTML = '<span class="st">reading</span><span>offset ' + Math.min(Math.floor(S.reveal), S.wire) + "</span>";
      return;
    }
    const T = S.tally;
    const where = R.status === "ok"
      ? "decoded " + R.stop + " header bytes"
      : "stopped at byte " + R.stop;
    verdictEl.innerHTML =
      '<span class="st ' + R.status + '">' + R.status + "</span>" +
      '<span class="reason">' + R.reason + "</span>" +
      "<span>" + where + "</span>" +
      (T.frames
        ? '<span class="tally">' + T.frames + " mutated frames &middot; " + T.ok + " ok &middot; " +
          T.malformed + " malformed &middot; " + T.truncated + " truncated &middot; " + T.unsupported + " unsupported &middot; 0 crashes</span>"
        : '<span class="tally">same checks, same order as decode.cpp</span>');
    speak(R.status + ", " + R.reason + ", " + where);
  }

  let quiet = true;
  function speak(text) {
    if (quiet || text === S.spoken) return;
    S.spoken = text;
    announceEl.textContent = text;
  }

  function flip(i) {
    if (i >= S.caplen) return;
    S.bytes[i] ^= 1 << Math.floor(Math.random() * 8);
    S.mutated.add(i);
    S.reveal = Infinity;
    cancelAnimationFrame(raf);
    update(true);
  }

  for (const b of tabs) b.addEventListener("click", () => { quiet = false; load(b.dataset.pkt, true); });

  document.querySelector("[role=tablist]").addEventListener("keydown", e => {
    const at = tabs.indexOf(document.activeElement);
    if (at < 0) return;
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const next = tabs[(to + tabs.length) % tabs.length];
    next.focus();
    quiet = false;
    load(next.dataset.pkt, true);
  });

  // Start from the clean frame each time and flip one bit in a field the decoder checks.
  // Flipping a MAC address or a checksum is legal and boring, so those are left out.
  const CHECKED = new Set(["ethertype", "vlan id", "version / ihl", "version", "total length",
    "flags / offset", "protocol", "payload length", "next header", "data offset", "length"]);
  $("flip").addEventListener("click", () => {
    quiet = false;
    S.bytes = FRAMES[S.key].slice();
    S.mutated.clear();
    const targets = [];
    for (const f of decode(S.bytes, S.wire).fields)
      if (CHECKED.has(f.k))
        for (let i = f.off; i < f.off + f.len && i < S.caplen; i++) targets.push(i);
    if (targets.length) flip(targets[Math.floor(Math.random() * targets.length)]);
  });
  $("reset").addEventListener("click", () => { quiet = false; load(S.key, false); });

  snap.addEventListener("input", () => {
    quiet = false;
    S.caplen = +snap.value;
    S.reveal = Infinity;
    cancelAnimationFrame(raf);
    update(false);
  });

  hexEl.addEventListener("click", e => {
    const c = e.target.closest("[data-i]");
    if (!c) return;
    quiet = false;
    S.focus = +c.dataset.i;
    flip(S.focus);
  });

  hexEl.addEventListener("keydown", e => {
    const c = e.target.closest("[data-i]");
    if (!c) return;
    const i = +c.dataset.i, n = cols();
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      quiet = false;
      flip(i);
      return;
    }
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, ArrowDown: i + n, ArrowUp: i - n, Home: 0, End: S.wire - 1 }[e.key];
    if (to === undefined || to < 0 || to >= S.wire) return;
    e.preventDefault();
    S.focus = to;
    S.hot = fieldAt(to);
    paint();
  });

  hexEl.addEventListener("focusin", e => {
    const c = e.target.closest("[data-i]");
    if (c) setHot(fieldAt(+c.dataset.i));
  });
  hexEl.addEventListener("focusout", e => {
    if (!hexEl.contains(e.relatedTarget)) setHot(-1);
  });

  function setHot(f) {
    if (f === S.hot) return;
    S.hot = f;
    if (S.reveal === Infinity) paint();
  }
  hexEl.addEventListener("pointerover", e => {
    const c = e.target.closest("[data-i]");
    setHot(c ? fieldAt(+c.dataset.i) : -1);
  });
  treeEl.addEventListener("pointerover", e => {
    const c = e.target.closest("[data-f]");
    setHot(c ? +c.dataset.f : -1);
  });
  hexEl.addEventListener("pointerleave", () => setHot(-1));
  treeEl.addEventListener("pointerleave", () => setHot(-1));

  let lastCols = cols();
  addEventListener("resize", () => {
    if (cols() !== lastCols) { lastCols = cols(); paint(); }
  });

  for (const li of document.querySelectorAll(".map li")) {
    const word = li.querySelector(".ms-state");
    if (word) li.dataset.state = word.textContent.trim().toLowerCase();
  }

  load("syn", false);
  if (!reduced.matches && "IntersectionObserver" in window) {
    S.shown.clear();
    S.reveal = 0;
    paint();
    new IntersectionObserver((entries, io) => {
      if (entries[0].isIntersecting) { io.disconnect(); play(); }
    }, { threshold: 0.3 }).observe($("bench"));
  }
})();
