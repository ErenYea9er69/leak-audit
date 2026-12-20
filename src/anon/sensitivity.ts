import { createRedactor, type Tally } from "../redact.js";
import type { Category, ColumnFinding, Sensitivity, SensitivityLevel } from "./types.js";
import { CATEGORIES } from "./types.js";

// Sensitivity classifier: given the few rows a stranger was handed, which kinds of personal or secret data do they hold?
// It reads raw rows in memory and returns names and categories only. A value is never copied into the result, and a
// test checks that.
//
// Three signals, in this order of weight:
//   1. the column name       `email`, `billing_address`, `ssn`, `encrypted_password`
//   2. the shape of a value  an email, a card number that passes Luhn, an IBAN, a JWT, a US social security number
//   3. the name of the table `patients` makes a table about health, `customers` makes a bare `name` column a person's name
// Shape detection is the Phase 2 redactor, so what is recognised here is exactly what would have been masked on disk.
//
// This is a list of names plus a few shapes, not an understanding of the data. A column called `col7` holding passport
// numbers is found only if its value looks like one, and passport numbers do not. The README lists what is not caught.

const LEVEL: Readonly<Record<Category, SensitivityLevel>> = {
  credential: "high",
  payment: "high",
  identity_document: "high",
  health: "high",
  special_category: "high",
  email: "medium",
  phone: "medium",
  address: "medium",
  name: "medium",
  birth_date: "medium",
  ip_address: "medium",
  geolocation: "medium",
  personal_text: "medium",
  financial: "medium",
  user_identifier: "low",
};
const RANK: Readonly<Record<SensitivityLevel, number>> = { none: 0, low: 1, medium: 2, high: 3 };

export const levelOf = (c: Category): SensitivityLevel => LEVEL[c];
export const maxLevel = (a: SensitivityLevel, b: SensitivityLevel): SensitivityLevel => (RANK[a] >= RANK[b] ? a : b);

const MAX_ROWS = 3;
const MAX_COLUMNS = 80;
const MAX_VALUE_CHARS = 2000;
const detector = createRedactor();

/** `BillingAddress`, `billing_address`, `billing-address` and `billing address` all become `billingaddress`. */
export function flat(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[^A-Za-z0-9]+/g, "")
    .toLowerCase();
}

const set = (...xs: string[]): ReadonlySet<string> => new Set(xs);

// --- column names --------------------------------------------------------------------------------------------------------

const CREDENTIAL = set(
  "password", "passwd", "pwd", "passphrase", "encryptedpassword", "passwordhash", "hashedpassword", "passhash", "pass", "secret", "clientsecret",
  "apikey", "accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "recoverytoken", "confirmationtoken", "privatekey", "secretkey",
  "salt", "otp", "totp", "mfasecret", "jwt", "token",
);
const CREDENTIAL_SUFFIX = /(?:token|secret|password|passwd|apikey)$/;
const PAYMENT = set(
  "cardnumber", "cardno", "cardnum", "creditcard", "creditcardnumber", "ccnumber", "ccnum", "cvv", "cvv2", "cvc", "cvc2", "securitycode", "iban", "bban",
  "bankaccount", "bankaccountnumber", "accountnumber", "accountno", "routingnumber", "sortcode", "last4", "cardlast4", "cardbrand", "cardexpiry", "expmonth", "expyear",
);
const PAYMENT_PROVIDER = /^(?:stripe|paypal|paddle|braintree|adyen|razorpay|square|lemonsqueezy)\w*(?:id|customer|token|source|intent|method|subscription)$/;
const PAYMENT_PREFIX = /^(?:paymentmethod|paymentintent|paymentsource)/;
const IDENTITY_DOC = set(
  "ssn", "socialsecuritynumber", "nino", "nationalinsurancenumber", "nationalid", "nationalidnumber", "nid", "cin", "idnumber", "idcard", "idcardnumber",
  "passport", "passportnumber", "passportno", "taxid", "taxnumber", "tin", "taxpayerid", "drivinglicense", "drivinglicence", "driverlicense", "driverslicense",
  "driverslicensenumber", "licensenumber", "licencenumber", "medicalrecordnumber", "mrn", "insurancenumber", "healthid",
);
const HEALTH_SHORT = set("bmi", "hiv", "mrn", "icd10");
// Long enough to be matched inside a name without catching `submission` for `bmi`.
const HEALTH_LONG = [
  "diagnos", "symptom", "medication", "prescription", "allerg", "treatment", "medicalhistory", "healthcondition", "medicalcondition", "bloodpressure", "bloodtype",
  "bloodgroup", "bloodsugar", "glucose", "insulin", "heartrate", "cholesterol", "pregnan", "vaccin", "immuniz", "healthcare", "patient",
];
const SPECIAL_SHORT = set("race", "sexualorientation");
const SPECIAL_LONG = ["ethnic", "religio", "politicalopinion", "politicalaffiliation", "disabilit", "tradeunion", "genetic", "biometric"];
const EMAIL = set("email", "emailaddress", "mail", "useremail", "owneremail", "contactemail", "workemail", "personalemail");
const PHONE = set("phone", "phonenumber", "mobile", "mobilenumber", "tel", "telephone", "cell", "cellphone", "msisdn", "whatsapp", "fax", "contactphone");
const ADDRESS = set(
  "address", "address1", "address2", "addressline1", "addressline2", "streetaddress", "street", "streetname", "housenumber", "zip", "zipcode", "postcode", "postalcode",
);
const NOT_A_POSTAL_ADDRESS = /(?:email|ip|mac|web|url|wallet|contract|blockchain|eth|btc)address$/;
const NAME = set(
  "firstname", "lastname", "fullname", "middlename", "givenname", "familyname", "surname", "displayname", "realname", "legalname", "preferredname", "nickname",
  "customername", "ownername", "contactname", "authorname", "membername", "fname", "lname", "username",
);
const BIRTH = set("dob", "birthdate", "dateofbirth", "birthday", "born");
const IP = set("ip", "ipaddress", "ipaddr", "clientip", "remoteip", "userip", "lastip", "signupip", "loginip", "lastloginip", "remoteaddr", "xforwardedfor");
const GEO = set("latitude", "longitude", "lat", "lng", "lon", "coordinates", "geo", "geolocation", "gps", "geom", "geog");
const PERSONAL_TEXT = set(
  "message", "messages", "messagebody", "messagetext", "chatmessage", "dm", "bio", "biography", "aboutme", "aboutyou", "diary", "journal", "comment", "comments",
  "feedback", "note", "notes", "memo",
);
// Money that belongs to a person. A catalogue `unitprice` is public by design and is not listed; `total` and `amount` count
// only inside a table that records transactions (see TRANSACTION_TABLE).
const FINANCIAL = set("salary", "income", "wage", "wages", "earnings", "balance", "accountbalance", "creditlimit", "netpay", "grosspay", "bonus", "expenses", "healthcareexpenses");
const TRANSACTION_AMOUNT = set("total", "amount", "subtotal", "grandtotal", "amountpaid", "amountdue", "amountcents");
const USER_ID = /^(?:user|owner|customer|account|author|member|profile|auth|creator|createdby|updatedby|employee|patient|client|tenant|supportrep|sender|recipient|assignee|buyer|seller)(?:id|ids|uid|uuid)$/;

// --- table names ---------------------------------------------------------------------------------------------------------

const HEALTH_TABLE = ["patient", "medical", "health", "clinic", "diagnos", "prescription", "medication", "allerg", "immuniz", "vaccin", "therapy", "hospital", "diabet", "mental", "symptom"];
const PERSON_TABLE = [
  "user", "profile", "customer", "client", "member", "employee", "patient", "person", "people", "contact", "account", "student", "staff", "lead", "subscriber", "applicant",
  "candidate", "attendee", "guest", "passenger", "driver", "rider", "author", "owner", "resident", "volunteer", "donor", "tenant",
];
const TRANSACTION_TABLE = ["invoice", "payment", "order", "transaction", "purchase", "subscription", "billing", "receipt", "charge", "refund", "payout"];
const MESSAGE_TABLE = ["message", "chat", "conversation", "inbox", "comment", "diary", "journal", "feedback"];

const includesAny = (s: string, parts: readonly string[]): boolean => parts.some((p) => s.includes(p));

interface TableSignals {
  health: boolean;
  person: boolean;
  transaction: boolean;
  messages: boolean;
}

function tableSignals(table: string): TableSignals {
  const t = flat(table);
  return { health: includesAny(t, HEALTH_TABLE), person: includesAny(t, PERSON_TABLE), transaction: includesAny(t, TRANSACTION_TABLE), messages: includesAny(t, MESSAGE_TABLE) };
}

/** Categories a column name alone points to. */
export function categoriesForColumn(column: string, table: TableSignals): Category[] {
  const f = flat(column);
  if (f === "") return [];
  const out = new Set<Category>();
  if (CREDENTIAL.has(f) || CREDENTIAL_SUFFIX.test(f) || /(?:password|passwd|pwd|pass)hash$/.test(f)) out.add("credential");
  if (PAYMENT.has(f) || PAYMENT_PROVIDER.test(f) || PAYMENT_PREFIX.test(f)) out.add("payment");
  if (IDENTITY_DOC.has(f)) out.add("identity_document");
  if (HEALTH_SHORT.has(f) || includesAny(f, HEALTH_LONG)) out.add("health");
  if (SPECIAL_SHORT.has(f) || includesAny(f, SPECIAL_LONG)) out.add("special_category");
  if (EMAIL.has(f) || /[a-z]email$/.test(f) || /[a-z]emailaddress$/.test(f)) out.add("email");
  if (PHONE.has(f) || /[a-z](?:phone|phonenumber|mobile)$/.test(f)) out.add("phone");
  if (ADDRESS.has(f) || (/[a-z]address$/.test(f) && !NOT_A_POSTAL_ADDRESS.test(f))) out.add("address");
  if (NAME.has(f) || /[a-z](?:firstname|lastname|fullname)$/.test(f) || (f === "name" && table.person)) out.add("name");
  if (BIRTH.has(f)) out.add("birth_date");
  if (IP.has(f)) out.add("ip_address");
  if (GEO.has(f)) out.add("geolocation");
  if (PERSONAL_TEXT.has(f) || (f === "body" || f === "content" ? table.messages : false)) out.add("personal_text");
  if (FINANCIAL.has(f) || (TRANSACTION_AMOUNT.has(f) && table.transaction)) out.add("financial");
  if (USER_ID.test(f)) out.add("user_identifier");
  return [...out];
}

// --- values --------------------------------------------------------------------------------------------------------------

const VENDOR_SECRET = /^(?:Bearer |sk_|rk_|ghp_|gho_|ghs_|xox[bap]-|AKIA|sb_secret_|eyJ)/;
const digitsOf = (s: string): number => s.replace(/\D/g, "").length;

/** Categories the shape of one value points to. Strings only: a bare number is not read as a card, however long it is. */
function categoriesForValue(value: unknown): Category[] {
  let text: string;
  if (typeof value === "string") text = value;
  else if (typeof value === "object" && value !== null) text = JSON.stringify(value);
  else return [];
  if (text === "") return [];
  const tally: Tally = {};
  detector.text(text.slice(0, MAX_VALUE_CHARS), tally);
  const out: Category[] = [];
  if ((tally.email ?? 0) > 0) out.push("email");
  if ((tally.phone ?? 0) > 0) out.push("phone");
  if ((tally.card ?? 0) > 0 && digitsOf(text) >= 13) out.push("payment");
  if ((tally.iban ?? 0) > 0) out.push("payment");
  if ((tally.pii ?? 0) > 0) out.push("identity_document");
  if ((tally.ip ?? 0) > 0) out.push("ip_address");
  if ((tally.jwt ?? 0) > 0 || (tally.secret ?? 0) > 0 || ((tally.token ?? 0) > 0 && VENDOR_SECRET.test(text.trim()))) out.push("credential");
  return out;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The rows of an answer: a list of objects, one object, or nothing the classifier can read by column. */
function rowsOf(data: unknown): { rows: Record<string, unknown>[]; scalars: unknown[] } {
  const items = Array.isArray(data) ? data : [data];
  const rows: Record<string, unknown>[] = [];
  const scalars: unknown[] = [];
  for (const item of items.slice(0, MAX_ROWS)) {
    if (isRecord(item)) rows.push(item);
    else scalars.push(item);
  }
  return { rows, scalars };
}

/** Column names of the answer, in first-seen order. Names only. */
export function columnsOf(data: unknown): string[] {
  const seen = new Set<string>();
  for (const row of rowsOf(data).rows) for (const k of Object.keys(row)) if (seen.size < MAX_COLUMNS) seen.add(k);
  return [...seen];
}

/**
 * @param data  parsed rows from a 2xx answer (at most the first 3 are read)
 * @param table name of the table or function, for the table-name signal
 */
export function classifySensitivity(data: unknown, table: string): Sensitivity {
  const { rows, scalars } = rowsOf(data);
  const signals = tableSignals(table);
  const columns = new Map<string, { categories: Set<Category>; via: Set<"name" | "value" | "table"> }>();
  const note = (column: string, c: Category, via: "name" | "value" | "table"): void => {
    let e = columns.get(column);
    if (e === undefined) {
      if (columns.size >= MAX_COLUMNS) return;
      columns.set(column, (e = { categories: new Set(), via: new Set() }));
    }
    e.categories.add(c);
    e.via.add(via);
  };

  for (const row of rows) {
    for (const [column, value] of Object.entries(row)) {
      for (const c of categoriesForColumn(column, signals)) {
        // Free text is flagged when a row actually holds some; the other names are flagged whether or not the sample has a value.
        if (c === "personal_text" && !(typeof value === "string" && value.trim() !== "")) continue;
        note(column, c, "name");
      }
      for (const c of categoriesForValue(value)) note(column, c, "value");
    }
  }
  for (const v of scalars) for (const c of categoriesForValue(v)) note("(value)", c, "value");

  const tableCategories: Category[] = [];
  if (signals.health && (rows.length > 0 || scalars.length > 0)) tableCategories.push("health");

  const all = new Set<Category>(tableCategories);
  const findings: ColumnFinding[] = [];
  for (const [name, e] of columns) {
    for (const c of e.categories) all.add(c);
    findings.push({ name, categories: CATEGORIES.filter((c) => e.categories.has(c)), via: (["name", "value", "table"] as const).filter((v) => e.via.has(v)) });
  }
  const categories = CATEGORIES.filter((c) => all.has(c));
  const level = categories.reduce<SensitivityLevel>((acc, c) => maxLevel(acc, LEVEL[c]), "none");
  return {
    level,
    categories,
    columns: findings,
    tableSignals: tableCategories,
    rowsLooked: rows.length + scalars.length,
  };
}
