import { supabase } from "../client.js";
export default function Admin() {
  const load = async () => {
    const { data } = await supabase.from("orders").select("*, order_items(*)");
    await supabase.from("audit_log").insert({ action: "view" });
    await supabase.rpc("get_stats", { days: 7 });
    await supabase.functions.invoke("send-email", { body: {} });
    return data;
  };
  return <button onClick={load}>Load</button>;
}
import { ADMIN_KEY } from "../client.js";
export async function adminPing() { return fetch("https://abcdefghijklmnopqrst.supabase.co/rest/v1/x", { headers: { apikey: ADMIN_KEY } }); }
window.__ping = adminPing;
export const exportAll = () => fetch("/api/admin/export");
window.__export = exportAll;
