import { lookup } from "node:dns/promises";
import { BlockList } from "node:net";

// Addresses a scanner must never connect to: loopback, private, link-local (cloud metadata is 169.254.169.254),
// carrier-grade NAT, documentation, multicast and reserved ranges. A declared host that resolves into one of them
// would aim the tool at the operator's own network.
const NON_PUBLIC = new BlockList();
const V4: [string, number][] = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const V6: [string, number][] = [
  // ::/96 is the deprecated IPv4-compatible range (::127.0.0.1); ::ffff:0:0:0/96 is IPv4-translated (SIIT).
  ["::", 96], ["::ffff:0:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23],
  ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
];
for (const [a, p] of V4) NON_PUBLIC.addSubnet(a, p, "ipv4");
for (const [a, p] of V6) NON_PUBLIC.addSubnet(a, p, "ipv6");

/** True only for a syntactically valid, globally routable address. Anything unparseable counts as not public. */
export function isPublicAddress(address: string): boolean {
  const addr = address.split("%")[0] ?? "";
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(addr);
  const v4 = mapped ? mapped[1]! : addr;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v4)) {
    // Only canonical dotted quads. "010.0.0.1" is read as octal by some stacks and as decimal by others.
    if (v4.split(".").some((o) => Number(o) > 255 || (o.length > 1 && o.startsWith("0")))) return false;
    return !NON_PUBLIC.check(v4, "ipv4");
  }
  if (!addr.includes(":") || !/^[0-9a-f:.]+$/i.test(addr)) return false;
  try {
    return !NON_PUBLIC.check(addr, "ipv6");
  } catch {
    return false;
  }
}

/** Default resolver: every A/AAAA record the OS resolver returns for the host. */
export async function resolveAll(host: string): Promise<string[]> {
  const records = await lookup(host, { all: true, verbatim: true });
  return records.map((r) => r.address);
}
