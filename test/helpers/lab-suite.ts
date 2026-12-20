import { loadRealData, startPgLab, type PgLab } from "./pg-lab.js";

export interface OpenLab {
  lab: PgLab | null;
  /** Pass as the `skip` option of describe/test: a string when no PostgreSQL is available, false otherwise. A skipped test is reported as skipped, never as passed. */
  skip: string | false;
}

/** Starts the real PostgreSQL lab with the real datasets loaded, or reports why it cannot. */
export async function openLab(): Promise<OpenLab> {
  const lab = await startPgLab();
  if ("skip" in lab) return { lab: null, skip: `no PostgreSQL server available: ${lab.skip}` };
  try {
    loadRealData(lab);
  } catch (e) {
    await lab.stop();
    throw e;
  }
  return { lab, skip: false };
}
