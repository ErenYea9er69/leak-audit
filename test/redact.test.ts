import assert from "node:assert/strict";
import { test } from "node:test";
import { MASKS, createRedactor, RedactionError, UsageError } from "../src/index.js";
import { PATTERN_NAMES, TEXT_RULES } from "../src/redact.js";

const R = createRedactor({ extraTerms: ["Jane Doe"] });
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";

// One rule on its own, so a near-miss is judged by that rule and not rescued or masked by another one.
function only(name: string, input: string): string {
  const rule = TEXT_RULES.find((r) => r.name === name);
  assert.ok(rule, `no text rule called ${name}`);
  return input.replace(rule.re, (m) => (rule.mask === undefined ? MASKS[rule.kind] : (rule.mask(m) ?? m)));
}
const viaJson = (input: string): string => JSON.stringify(R.json(JSON.parse(input)));
const norm = (input: string): string => JSON.stringify(JSON.parse(input));

interface Case {
  /** [input, the secret part that must be gone from the output] */
  hit: [string, string][];
  /** left exactly as it was */
  miss: string[];
  run: (s: string) => string;
}

const CASES: Record<string, Case> = {
  jwt: {
    run: (s) => only("jwt", s),
    hit: [[`token ${JWT} end`, "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"]],
    miss: ["foo.bar.baz", "version.1.2.3", "eyJhbGciOiJIUzI1NiJ9", "a.eyJ.b", "eyJhbGciOiJIUzI1NiJ9.notapayload.sig"],
  },
  bearer: {
    run: (s) => only("bearer", s),
    hit: [["Authorization: Bearer abcdefghij1234567890XYZ", "abcdefghij1234567890XYZ"]],
    miss: ["Bearer authentication is required", "bearer token missing", "Bearer abc123"],
  },
  vendor_token: {
    run: (s) => only("vendor_token", s),
    hit: [
      ["key sb_secret_AbCdEf1234567890", "AbCdEf1234567890"],
      ["key sb_publishable_AbCdEf1234567890", "AbCdEf1234567890"],
      ["sk_live_abcdefghijklmnop1234", "abcdefghijklmnop1234"],
      [`ghp_${"a1B2".repeat(9)}`, "a1B2a1B2"],
      ["AKIAIOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"],
      ["xoxb-1234567890-abcdefghij", "1234567890-abcdefghij"],
      [`AIza${"Sy1234567890abcdefghij_-ABCDEFGHIJKLM".slice(0, 35)}`, "Sy1234567890abcdef"],
      [`npm_${"a1B2".repeat(9)}`, "a1B2a1B2"],
      ["whsec_abcdefghijklmnop1234", "abcdefghijklmnop1234"],
    ],
    miss: ["task_live_abcdefghijklmnop1234", "sk_live_short", "sb_secret_", "AKIA123", "mysb_secret_abcdefghij", "ghp_tooshort"],
  },
  email: {
    run: (s) => only("email", s),
    hit: [
      ["write to alice.smith+tag@example.co.uk now", "alice.smith"],
      ["mailto:bob%40example.com", "bob"],
      ["józef@example.pl", "józef"],
    ],
    miss: ["user@localhost", "pkg@1.2.3", "@handle", "a@b.c", "meet @ noon at cafe.com", "npm@latest", "name@"],
  },
  uuid: {
    run: (s) => only("uuid", s),
    hit: [
      ["id 550e8400-e29b-41d4-a716-446655440000.", "550e8400"],
      ["550E8400-E29B-41D4-A716-446655440000", "550E8400"],
      ["user_550e8400-e29b-41d4-a716-446655440000", "550e8400"],
    ],
    miss: ["550e8400-e29b-41d4-a716-44665544000", "550e8400-e29b-41d4-a716-4466554400000", "550e8400-e29b-41d4-a716", "zzzzzzzz-e29b-41d4-a716-446655440000"],
  },
  prefixed_id: {
    run: (s) => only("prefixed_id", s),
    hit: [["customer cus_NffrFeUfNV2Hib paid", "NffrFeUfNV2Hib"], ["pi_3MtwBwLkdIwHu7ix28a3tqPa", "3MtwBwLkdIwHu7ix28a3tqPa"]],
    miss: ["prod_configurationmanager", "in_stock", "price_per_unit", "cs_go_players", "xcus_NffrFeUfNV2Hib"],
  },
  phone: {
    run: (s) => only("phone", s),
    hit: [
      ["call +216 20 123 456 now", "123 456"],
      ["+12025550123", "2025550123"],
      ["+44 20 7946 0958", "7946"],
      ["+1 (415) 555-2671", "555-2671"],
    ],
    miss: ["2026-12-19T10:00:00+01:00", "+01:00", "+12345", "+1.2.3", "C++ 14 and 17", "1+1=2", "+1-2-3-4-5-6", "abc+12025550123"],
  },
  phone_nanp: {
    run: (s) => only("phone_nanp", s),
    hit: [["(415) 555-2671", "555-2671"], ["415-555-2671", "555-2671"], ["call 415.555.2671 now", "555.2671"]],
    miss: ["2026-12-19", "192.168.100.200", "123-45-6789", "12-19-2026", "4155552671"],
  },
  generic_token: {
    run: (s) => only("generic_token", s),
    hit: [
      ["a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", "a1b2c3d4"],
      [`sha ${"0123456789abcdef".repeat(4)}`, "0123456789abcdef"],
      ["Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A", "Zm9vYmFy"],
    ],
    miss: [
      "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d", // 31 characters
      "abcdefghijklmnopqrstuvwxyzabcdefghijklmn", // letters only
      "1234567890123456789012345678901234567890", // digits only
      "2024-12-19-annual-report-for-the-board-of-directors", // a slug
    ],
  },
  assignment: {
    run: (s) => R.text(s),
    hit: [
      ["apikey=abc123&x=1", "abc123"],
      ['{"password":"hunter 2 wrong","n":1}', "hunter 2 wrong"],
      ["access_token: abc123", "abc123"],
      ["client_secret='s3cr3t value' ok", "s3cr3t value"],
      ['"password":"never closed', "never closed"],
      ["X-Amz-Signature=deadbeef", "deadbeef"],
      ["csrf_token=abc77 and x-auth-token: def88", "abc77"],
      ["Cookie sb-abcd-auth-token=zz99", "zz99"],
    ],
    miss: ["token_count=5", "tokens=a,b", "secretary=Ann", "author=eq.5", "password", "password:", '{"passwordless":true}', "codec=h264", "error code: 42501", "monkey=1", "password: null", "apikey="],
  },
  embedded_url: {
    run: (s) => R.text(s),
    hit: [
      ["see https://h.example/cb?access_token=abc123&state=ok.", "abc123"],
      ["go to https://x.example/u/12345678?code=zzz9", "zzz9"],
      ["see https://h.example/cb?id=eq.77&email=eq.a%40b.com)", "a%40b"],
    ],
    miss: ["see https://example.com/docs/page?lang=en&q=search", "http://example.com/a/b"],
  },
  url_query: {
    run: (s) => R.url(s),
    hit: [
      ["https://h.example/rest/v1/p?apikey=sb_publishable_AbCdEf123456&limit=2", "AbCdEf123456"],
      ["https://h.example/x?access_token=abc123", "abc123"],
      ["https://h.example/x?token=abc123&Sig=zz9", "zz9"],
      ["https://h.example/x?id=eq.42", "42"],
      ["https://h.example/x?email=eq.alice%40example.com", "alice"],
      ["https://h.example/x?name=eq.Bob+Smith", "Smith"],
      ["https://h.example/x?orders.user_id=eq.9001", "9001"],
    ],
    miss: [
      "https://h.example/rest/v1/p?select=id,email,orders(*)&limit=2&order=created_at.desc",
      "https://h.example/x?author=eq.5&is_admin=is.null&user_id=is.null&sort_key=a",
    ],
  },
  url_path_number: {
    run: (s) => R.url(s),
    hit: [["https://h.example/api/users/12345678/orders", "12345678"]],
    miss: ["https://h.example/v1/items/1234", "https://h.example/files/report-2026.pdf", "https://h.example/rest/v1/profiles"],
  },
  key_secret: {
    run: viaJson,
    hit: [
      ['{"password":"x9y8z7"}', "x9y8z7"],
      ['{"n":{"api_key":"k3y4"}}', "k3y4"],
      ['{"refresh_token":{"a":"deep7"}}', "deep7"],
      ['{"meta":"{\\"password\\":\\"inner9\\"}"}', "inner9"],
      ['{"csrf_token":"c5rf77","x-auth-token":"xa77","sb-abcd-auth-token":"sb77","new_password":"np77"}', "77"],
    ],
    miss: [
      '{"passwordless":true,"code":"42501","key":"avatars/a.png","token_count":3,"tokens":["a"],"secretary":"Ann","password":null,"has_password":true,"hint":null}',
    ],
  },
  key_email: {
    run: viaJson,
    hit: [['{"email":"masked-even-if-not-an-address"}', "masked-even"], ['{"u":{"Email":"q"}}', '"q"']],
    miss: ['{"email_verified":true,"emailed_at":"2026-01-01","mailbox":"inbox","email":""}'],
  },
  key_phone: {
    run: viaJson,
    hit: [['{"phone":"21620123456"}', "21620123456"], ['{"phone_number":21620123456}', "21620123456"]],
    miss: ['{"telemetry":"on","phonetic":"x","microphone":"on"}'],
  },
  key_id: {
    run: viaJson,
    hit: [['{"id":7,"user_id":"u_1"}', "u_1"], ['{"userId":"x77","ownerID":5}', "x77"], ['{"ids":[11,22]}', "22"]],
    miss: ['{"valid":true,"paid":10,"android":"x","grid":3,"identity":"x","width":4}'],
  },
  key_name: {
    run: viaJson,
    hit: [['{"name":"Bob","full_name":"Bob Brown"}', "Brown"], ['{"username":"bobby"}', "bobby"], ['{"name":{"first":"Ann","last":"Lee"}}', "Lee"]],
    miss: ['{"table_name":"profiles","filename":"a.png","hostname":"h","column_name":"id","username_taken":false}'],
  },
  extra_term: {
    run: (s) => R.text(s),
    hit: [["Thanks Jane Doe!", "Jane"], ["jane doe wrote", "jane"]],
    miss: ["Jane Doeson", "aJane Doe", "Jane  Doe"],
  },
  iban: {
    run: (s) => only("iban", s),
    hit: [
      ["pay DE89 3704 0044 0532 0130 00 now", "3704 0044"],
      ["GB82WEST12345698765432", "WEST1234"],
      ["TN59 1000 6035 1835 9847 8831", "6035 1835"],
      ["fr14 2004 1010 0505 0001 3m02 606", "2004 1010"],
    ],
    miss: ["AB12 CDEF GHIJ KLMN", "DE89 3704 0044 0532 0130 01", "reference ABCD1234", "XY99 0000 0000 0000 0000 0000", "see GB82 WEST"],
  },
  card: {
    run: (s) => only("card", s),
    hit: [
      ["card 4111 1111 1111 1111 ok", "4111 1111"],
      ["4111-1111-1111-1111", "1111-1111"],
      ["5500005555555559", "55000055"],
      ["Amex 3782 822463 10005", "822463"],
      ["pay 4111111111111111 25 items", "4111111111111111"],
      ["2223000048400011", "22230000"],
    ],
    miss: [
      "4111 1111 1111 1112", // fails Luhn
      "1734567890123", // epoch milliseconds start with 1
      "1812345678901234567", // snowflake id
      "12345678901234567890", // 20 digits: a longer number is not cut into a card
      "4111 1111 1111 111",
      "2026-12-19 10:30:45",
      "4111 1111-1111 1111", // mixed separators
    ],
  },
  ssn: {
    run: (s) => only("ssn", s),
    hit: [["ssn 123-45-6789 end", "6789"], ["078-05-1120", "1120"]],
    miss: ["000-12-3456", "666-12-3456", "900-12-3456", "123-00-6789", "123-45-0000", "2026-12-19", "1234-56-7890", "123-45-67890"],
  },
  ipv4: {
    run: (s) => only("ipv4", s),
    hit: [["from 203.0.113.45 today", "203.0.113.45"], ["10.0.0.1", "10.0.0.1"], ["ip=255.255.255.255;", "255.255.255"]],
    miss: ["version 1.2.3.4.5", "Chrome/120.0.6099.109", "256.1.1.1", "1.2.3", "3.14.15.926", "10.0.0.1.5", "1..2.3.4"],
  },
  ipv6: {
    run: (s) => only("ipv6", s),
    hit: [
      ["addr 2a01:4f8:c17:abcd::1 ok", "c17:abcd"],
      ["2001:0db8:85a3:0000:0000:8a2e:0370:7334", "85a3"],
      ["fe80::1ff:fe23:4567:890a", "4567"],
    ],
    miss: ["12:30:45", "std::string", "aa:bb:cc:dd:ee:ff", "::1", "1::", "10:15:30:45", "a::b", "dead:beef", "1:2:3:4:5:6:7:8:9"],
  },
  key_card: {
    run: viaJson,
    hit: [['{"card_number":"4111111111111111","cvv":"123","pan":"x91","cc":"x92"}', "x9"], ['{"Card No":"k77"}', "k77"]],
    miss: ['{"card_last4":"1111","card_type":"visa","cardholder_country":"TN","cardinal":1,"cc_enabled":true,"accounts":3}'],
  },
  key_iban: {
    run: viaJson,
    hit: [['{"iban":"x11","bank_account":"x12","accountNumber":"x13","routing_number":"x14"}', "x1"]],
    miss: ['{"ibans_count":2,"bank_name":"X","accounting":"on","account_type":"checking"}'],
  },
  key_ip: {
    run: viaJson,
    hit: [['{"ip":"x21","last_login_ip":"x22","ip_address":"x23","x-forwarded-for":"x24","clientIp":"x25"}', "x2"]],
    miss: ['{"ipsum":"lorem","tip":5,"skip":1,"ship_date":"2026-01-01","zip_code_count":1,"description":"x"}'],
  },
  key_pii: {
    run: viaJson,
    hit: [
      ['{"ssn":"sv1","date_of_birth":"sv2","street":"sv3","zip":"sv4","lat":1.5,"bio":"sv5","notes":["sv6"],"passport_number":"sv7","diagnosis":"sv8"}', "sv"],
      ['{"address":{"line1":"sv9","city":"sv10"},"Postal Code":"sv11","religion":"sv12","salary":85000}', "sv"],
    ],
    miss: ['{"address_verified":true,"zipped":false,"notes_count":3,"lateral":"x","bionic":"y","aboutus":"u","racer":"z","latest":"2026","message":"permission denied","hint":null}'],
  },
};

test("every pattern has a positive case and a near-miss, and nothing is untested", () => {
  assert.deepEqual(Object.keys(CASES).sort(), [...PATTERN_NAMES].sort());
  for (const [name, c] of Object.entries(CASES)) {
    assert.ok(c.hit.length >= 1 && c.miss.length >= 1, `${name} needs both kinds of case`);
  }
});

for (const [name, c] of Object.entries(CASES)) {
  test(`pattern ${name}: masks the positive cases`, () => {
    for (const [input, secret] of c.hit) {
      const out = c.run(input);
      assert.notEqual(out, input, `${name}: not masked: ${input}`);
      assert.ok(!out.includes(secret), `${name}: "${secret}" survived in: ${out}`);
    }
  });
  test(`pattern ${name}: leaves the near-misses alone`, () => {
    for (const input of c.miss) {
      const expected = name.startsWith("key_") ? norm(input) : input;
      assert.equal(c.run(input), expected, `${name}: wrongly changed: ${input}`);
    }
  });
}

test("mask tags are not themselves matched by any pattern", () => {
  for (const tag of Object.values(MASKS)) assert.equal(R.text(tag), tag);
  assert.equal(R.text("Bearer [token]"), "Bearer [token]");
});

test("a URL keeps its host, path and harmless parameters, and loses what is secret", () => {
  const out = R.url(
    "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?select=id,email&apikey=sb_publishable_AbCdEf123456&access_token=" +
      `${JWT}&id=eq.42&limit=2#frag`,
  );
  assert.equal(out, "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?select=id,email&apikey=[secret]&access_token=[secret]&id=eq.[id]&limit=2");
});

test("percent-encoded and plus-encoded forms are decoded before they are judged", () => {
  assert.ok(!R.url("https://h.example/users/alice%40example.com").includes("alice"));
  assert.ok(!R.url("https://h.example/x?q=bob%40example.com").includes("bob"));
  assert.equal(R.url("https://h.example/x?a=%ZZ"), "https://h.example/x?a=%ZZ"); // not decodable: kept as written
});

test("a redirect target in a Location header is masked like any other URL", () => {
  const { headers, dropped } = R.headers({ Location: "/login?token=abc123&next=/x", "Set-Cookie": "sb=abc", "X-Other": "v", "Content-Range": "0-2/1000" });
  assert.deepEqual(headers, { location: "/login?token=[secret]&next=/x", "content-range": "0-2/1000" });
  assert.deepEqual(dropped.sort(), ["set-cookie", "x-other"]);
});

test("JSON: keys decide, values are checked too, and a key called __proto__ stays a key", () => {
  const out = R.json(JSON.parse('{"__proto__":{"email":"a@b.co"},"rows":[{"user_id":"u1","title":"mail bob@example.com"}]}')) as Record<string, unknown>;
  assert.equal(JSON.stringify(out), '{"__proto__":{"email":"[email]"},"rows":[{"user_id":"[id]","title":"mail [email]"}]}');
  assert.equal(({} as Record<string, unknown>)["email"], undefined);
  assert.equal(Object.getPrototypeOf(out), null);
});

test("an email used as an object key is masked", () => {
  assert.equal(JSON.stringify(R.json({ "alice@example.com": 1 })), '{"[email]":1}');
});

test("limits: too deep, too many values, wrong types and oversized text all throw RedactionError", () => {
  let deep: unknown = "x";
  for (let i = 0; i < 100; i++) deep = { a: deep };
  assert.throws(() => R.json(deep), (e) => e instanceof RedactionError && e.exitCode === 40);
  assert.throws(() => R.json(new Array(300_000).fill(1)), RedactionError);
  assert.throws(() => R.json({ a: undefined }), RedactionError);
  assert.throws(() => R.json({ a: 10n }), RedactionError);
  assert.throws(() => R.text("x".repeat(9 * 1024 * 1024)), RedactionError);
  assert.throws(() => R.url("not a url"), RedactionError);
  assert.throws(() => R.url("ftp://h.example/x"), RedactionError);
  assert.throws(() => R.text(5 as unknown as string), RedactionError);
});

test("extraTerms are validated", () => {
  assert.throws(() => createRedactor({ extraTerms: ["a"] }), UsageError);
  assert.throws(() => createRedactor({ extraTerms: ["ok\nname"] }), UsageError);
  assert.equal(createRedactor({ extraTerms: ["A.B (c)"] }).text("see A.B (c) now"), "see [name] now"); // metacharacters are literal
});

test("masking twice changes nothing, and planted secrets never survive (seeded fuzz)", () => {
  let seed = 12345;
  const rnd = (n: number): number => {
    seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
    return (seed >>> 8) % n;
  };
  const secrets = [
    "alice@example.com", "+216 20 123 456", JWT, "550e8400-e29b-41d4-a716-446655440000", "sb_secret_AbCdEf1234567890",
    "cus_NffrFeUfNV2Hib", "(415) 555-2671", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", "Bearer abcdefghij1234567890XYZ",
  ];
  const glue = [" ", "\n", ",", "\"", "'", "=", "&", "?", "/", ":", "[", "]", "(", ")", "password=", "apikey=", "https://h.example/p?", "access_token=", "\\", "%40"];
  const filler = ["the", "42", "x-y", "...", "id", "name", "ok"];
  let checked = 0;
  for (let i = 0; i < 1500; i++) {
    const parts: string[] = [];
    const planted: string[] = [];
    const count = 2 + rnd(8);
    for (let j = 0; j < count; j++) {
      const roll = rnd(3);
      if (roll === 0) {
        const s = secrets[rnd(secrets.length)]!;
        planted.push(s);
        parts.push(` ${s} `); // padded, so no neighbouring text can glue itself onto the secret
      } else parts.push(roll === 1 ? glue[rnd(glue.length)]! : filler[rnd(filler.length)]!);
    }
    const input = parts.join(rnd(2) === 0 ? "" : " ");
    const once = R.text(input);
    assert.equal(R.text(once), once, `not stable: ${JSON.stringify(input)}`);
    for (const s of planted) {
      const core = s.replace(/^Bearer /, "");
      assert.ok(!once.includes(core), `survived: ${core} in ${JSON.stringify(input)} -> ${JSON.stringify(once)}`);
      checked++;
    }
  }
  assert.ok(checked > 1500, `only ${checked} secrets were planted`);
});

test("masked URLs are stable too: url(url(x)) and text(url(x)) equal url(x) (seeded fuzz)", () => {
  let seed = 777;
  const rnd = (n: number): number => {
    seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
    return (seed >>> 8) % n;
  };
  const segs = ["rest", "v1", "profiles", "550e8400-e29b-41d4-a716-446655440000", "12345678", "alice%40example.com", "a%20b", "%ZZ", "cus_NffrFeUfNV2Hib", "x.y", "[id]"];
  const params = [
    "apikey=sb_publishable_AbCdEf123456", "access_token=abc", "id=eq.42", "select=id,email,orders(*)", "name=eq.Bob+Smith", "x=%ZZ",
    "q=a+b", "limit=2", "email=eq.a%40b.com", "token=", "flag", "a=b=c", "id=is.null", "u=https://o.example/p?apikey=zz9", "code=12 3", "n=+216%2020%20123%20456",
  ];
  for (let i = 0; i < 1500; i++) {
    const path = Array.from({ length: 1 + rnd(4) }, () => segs[rnd(segs.length)]).join("/");
    const query = Array.from({ length: rnd(4) }, () => params[rnd(params.length)]).join("&");
    const input = `https://h.example/${path}${query === "" ? "" : `?${query}`}`;
    const out = R.url(input);
    assert.equal(R.url(out), out, `url not stable: ${input} -> ${out}`);
    assert.equal(R.text(out), out, `text not stable over a masked url: ${input} -> ${out}`);
  }
});

test("hostile 5 MiB inputs finish in linear time (no catastrophic backtracking)", () => {
  const size = 5 * 1024 * 1024;
  const hostile: Record<string, string> = {
    letters: "a".repeat(size),
    at_signs: "a@".repeat(size / 2),
    dotted_domain: `a@${"b.".repeat(size / 2 - 3)}`,
    jwt_starts: "eyJ".repeat(size / 3),
    jwt_dots: `eyJabcdef.eyJabcdef.${"a.".repeat(size / 2 - 20)}`,
    assignments: 'password="'.repeat(size / 10),
    names_only: "token=".repeat(size / 6),
    pluses: "+1 ".repeat(size / 3),
    digit_dashes: "1-".repeat(size / 2),
    urls: "https://a.b/?x=1&".repeat(size / 17),
    percent: "%40".repeat(size / 3),
    unicode: "é".repeat(size / 2),
  };
  for (const [name, input] of Object.entries(hostile)) {
    const start = process.hrtime.bigint();
    R.text(input);
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(ms < 8000, `${name} took ${Math.round(ms)} ms`);
  }
});

// A realistic row, one field per class of personal data. Nothing in `LEAKS` may survive into the sample.
const ROW = {
  id: 7, email: "a@b.example", full_name: "Sarah Connor",
  card_number: "4111 1111 1111 1111", card: "4111111111111111", pan: "5500005555555559",
  iban: "DE89 3704 0044 0532 0130 00", last_ip: "203.0.113.45", ipv6: "2a01:4f8:c17:abcd::1",
  dob: "1990-04-12", ssn: "123-45-6789", national_id: "08123456", cin: "08123456", passport: "X1234567",
  address: "12 Rue de Paris, 75001 Paris", zip: "75001", lat: 36.8065, lng: 10.1815, location: { latitude: 36.8065, longitude: 10.1815 },
  bio: "Hi, I'm Sarah and I live in Tunis, call 20 123 456", notes: "patient Ahmed Ben Ali has diabetes", diagnosis: "type 2 diabetes",
  message: "my iban is DE89370400440532013000 and my card 4111-1111-1111-1111 from 198.51.100.7",
  contact: "+216 20 123 456", salary: 85000, handle: "@sconnor", health_condition: "HIV",
};
const LEAKS = [
  "4111", "5500005555", "3704", "203.0.113.45", "2a01:4f8", "1990-04-12", "123-45-6789", "08123456", "X1234567", "Rue de Paris", "75001",
  "36.8065", "10.1815", "Sarah", "Tunis", "20 123 456", "Ahmed", "diabetes", "DE89370400440532013000", "198.51.100.7", "216 20", "85000", "sconnor", "HIV",
];

test("one row with every class of personal data: none of it reaches the masked sample", () => {
  const out = JSON.stringify(R.json(ROW));
  for (const leak of LEAKS) assert.ok(!out.includes(leak), `${leak} survived in ${out}`);
  assert.equal(R.json(R.json(ROW)) !== undefined && JSON.stringify(R.json(R.json(ROW))), out, "a second pass changes nothing");
});

test("the same row through the ledger: counts per kind are recorded and no byte of the data is on disk", async () => {
  const { openLedger, resp, tmp, allBytes } = await import("./evidence-helpers.js");
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const line = l.record(resp({ body: JSON.stringify([ROW, ROW]) }));
    assert.equal(line.rows, 2);
    for (const kind of ["card", "iban", "ip", "pii"] as const) assert.ok((line.redactions[kind] ?? 0) >= 1, `no ${kind} redaction counted`);
    const disk = allBytes(dir);
    for (const leak of LEAKS) assert.ok(!disk.includes(leak), `${leak} is on disk`);
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("look-alikes of the new shapes are left alone in running text", () => {
  for (const same of [
    "at 12:30:45 UTC", "std::string and std::vector", "Chrome/120.0.6099.109 Safari/537.36", "build 1.2.3.4.5", "ts 1734567890123",
    "id 1812345678901234567", "mac aa:bb:cc:dd:ee:ff", "AB12 CDEF GHIJ KLMN", "2026-12-19", "order 12345678901234567890",
  ]) {
    assert.equal(R.text(same), same, same);
  }
});

test("the new masks are idempotent: masking masked text changes nothing, in text, URLs and JSON", () => {
  for (const x of [
    "card 4111 1111 1111 1111 and DE89 3704 0044 0532 0130 00 from 10.0.0.1 / 2a01:4f8:c17:abcd::1, ssn 123-45-6789",
    "[card][iban][ip][pii]", "ip=[ip] card=[card]", "token=4111111111111111",
  ]) {
    const once = R.text(x);
    assert.equal(R.text(once), once, x);
  }
  const u = R.url("https://h.example/x?ip=eq.10.0.0.1&address=eq.12+Rue&iban=eq.DE89370400440532013000&card=4111111111111111&limit=2");
  assert.equal(u, "https://h.example/x?ip=eq.[ip]&address=eq.[pii]&iban=eq.[iban]&card=[card]&limit=2");
  assert.equal(R.url(u), u);
});

test("5 MiB of input aimed at the new patterns still finishes in a few seconds", () => {
  const rep = (s: string): string => s.repeat(Math.ceil((5 * 1024 * 1024) / s.length));
  for (const unit of ["AB12 AB12 AB12 AB12 ", "4111 1111 1111 111 ", "a:a:a:", "1.1.1.1 ", "123-45-678-", "fe80::1 "]) {
    const t = Date.now();
    R.text(rep(unit));
    assert.ok(Date.now() - t < 8000, `${unit.trim()} took ${Date.now() - t} ms`);
  }
});
