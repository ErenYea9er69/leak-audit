import assert from "node:assert/strict";
import { test } from "node:test";
import { isPublicAddress } from "../src/index.js";

test("public addresses pass", () => {
  for (const a of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "172.15.255.255", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"]) {
    assert.equal(isPublicAddress(a), true, a);
  }
});

test("loopback, private, link-local, metadata, CGNAT, multicast, documentation and reserved ranges are refused", () => {
  const bad = [
    "0.0.0.0", "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1",
    "169.254.169.254", "100.64.0.1", "100.127.255.255", "198.18.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1",
    "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
    "::", "::1", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1", "2002:7f00:1::1",
    "64:ff9b::7f00:1", "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254",
  ];
  for (const a of bad) assert.equal(isPublicAddress(a), false, a);
});

test("anything that is not an IP address is refused", () => {
  for (const a of ["", "garbage", "999.1.1.1", "1.2.3", "8.8.8.8.8", "example.com", "::g", "0x7f.0.0.1", "127.1", "2130706433"]) {
    assert.equal(isPublicAddress(a), false, a);
  }
});

test("IPv4-compatible, IPv4-translated, site-local and new documentation IPv6 ranges are refused", () => {
  for (const a of ["::127.0.0.1", "::7f00:1", "::a9fe:a9fe", "0:0:0:0:0:0:7f00:1", "::ffff:0:7f00:1", "fec0::1", "feff::1", "3fff::1", "3fff:fff::1"]) {
    assert.equal(isPublicAddress(a), false, a);
  }
  // positive controls next to the new ranges
  for (const a of ["2606:4700:4700::1111", "2a00:1450:4001:81b::200e", "::ffff:8.8.8.8", "::ffff:0808:0808"]) assert.equal(isPublicAddress(a), true, a);
});

test("IPv4 with leading zeros is refused: some stacks read it as octal", () => {
  for (const a of ["010.0.0.1", "0177.0.0.1", "01.2.3.4", "8.8.8.08", "008.8.8.8"]) assert.equal(isPublicAddress(a), false, a);
  assert.equal(isPublicAddress("8.8.8.8"), true);
  assert.equal(isPublicAddress("1.0.0.1"), true);
});
