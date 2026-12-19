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
