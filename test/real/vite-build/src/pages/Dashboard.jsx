import { supabase } from "../client.js";
export default function Dashboard() {
  const up = async (f) => supabase.storage.from("avatars").upload("me.png", f);
  const notes = async () => supabase.from("notes").select("*").eq("owner", "x");
  const del = async () => supabase.from("notes").delete().eq("id", 1);
  return <div onClick={() => { up(); notes(); del(); }}>Dashboard</div>;
}
