import { createClient } from "@supabase/supabase-js";
import { SUPABASE_URL, SUPABASE_ANON_KEY } from "./config.js";

const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
const root = document.getElementById("app");

async function render() {
  const [customers, invoices, lines, tracks, albums, artists, genres] = await Promise.all([
    supabase.from("customer").select("*").limit(50),
    supabase.from("invoice").select("*, invoice_line(*)").order("invoice_date", { ascending: false }).limit(20),
    supabase.from("invoice_line").select("*").limit(50),
    supabase.from("track").select("*").limit(100),
    supabase.from("album").select("*").limit(100),
    supabase.from("artist").select("*").limit(100),
    supabase.from("genre").select("*"),
  ]);
  const staff = await supabase.from("employee").select("*");
  const contacts = await supabase.from("employee_contacts").select("*");
  const safeContacts = await supabase.from("employee_contacts_safe").select("*");
  const playlists = await supabase.from("playlist").select("*");
  const waitlist = await supabase.from("waitlist").select("*");
  const points = await supabase.from("loyalty_points").select("*");
  const passengers = await supabase.from("passengers").select("*").limit(20);
  const diabetes = await supabase.from("diabetes").select("*").limit(20);
  const shop = await supabase.schema("pagila").from("staff").select("*").limit(10);
  const pagilaCustomers = await supabase.schema("pagila").from("customer").select("*").limit(10);
  const total = await supabase.rpc("count_tracks");
  const everyone = await supabase.rpc("get_all_customers");
  const sum = await supabase.rpc("add_two", { a: 1, b: 2 });
  await supabase.rpc("log_visit");
  root.textContent = [customers, invoices, lines, tracks, albums, artists, genres, staff, contacts, safeContacts, playlists, waitlist, points, passengers, diabetes, shop, pagilaCustomers, total, everyone, sum]
    .map((r) => (r.error ? r.error.message : (Array.isArray(r.data) ? r.data.length : r.data) + " rows"))
    .join("\n");
}

render();
