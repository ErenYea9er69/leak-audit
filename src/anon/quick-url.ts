import { UsageError } from "../errors.js";

export function validateQuickProjectUrl(raw: string): { ref: string; origin: string } {
  let u: URL;
  try { u = new URL(raw); } catch { throw new UsageError("quick needs a valid Supabase project URL"); }
  const match = /^([a-z]{20})\.supabase\.co$/.exec(u.hostname.toLowerCase());
  if (u.protocol !== "https:" || match === null || u.port !== "" || u.username || u.password || u.pathname !== "/" || u.search || u.hash) {
    throw new UsageError("quick accepts only the exact project origin https://<20-letter-ref>.supabase.co, with no path, query, credentials or port");
  }
  return { ref: match[1]!, origin: `https://${match[1]}.supabase.co` };
}
