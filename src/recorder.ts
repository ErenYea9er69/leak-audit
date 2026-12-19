import { LedgerWriteError, StrangerTestError } from "./errors.js";
import type { Guard, GuardRequest, GuardResponse } from "./guard.js";
import type { Ledger, RecordOptions } from "./ledger.js";
import type { RequestLine } from "./ledger-format.js";

// The one object checks should send traffic through. Guard and ledger are separate on purpose (policy on one side,
// evidence on the other), but a check that calls guard.request() and forgets ledger.record() leaves a request the
// report cannot account for. Here the two happen together, so that cannot be forgotten:
//   - a request the guard refuses or that fails in transit leaves a `failure` line, then the error is thrown again;
//   - a response that cannot be recorded (redaction failed, disk full, ledger corrupt) is NOT returned to the caller.
//     The request was sent and its budget is spent, but evidence that is not in the ledger must not drive a finding.
// This file sends nothing itself and imports nothing from guard.ts but types.

export interface Recorded {
  response: GuardResponse;
  line: RequestLine;
}

export interface Recorder {
  request(req: GuardRequest, opts?: RecordOptions): Promise<Recorded>;
}

export function createRecorder(guard: Guard, ledger: Ledger): Recorder {
  function failed(req: { method?: string; url: string }, original: unknown, opts: RecordOptions | undefined): never {
    try {
      ledger.recordFailure(req, original, opts);
    } catch (recording) {
      const was = original instanceof StrangerTestError ? original.code : "UNKNOWN";
      const why = recording instanceof StrangerTestError ? recording.code : "UNKNOWN";
      throw new LedgerWriteError(`the request failed (${was}) and the failure could not be recorded (${why}); stop and check the evidence directory`, {
        requestFailure: was,
        recordingFailure: why,
      });
    }
    throw original;
  }

  return Object.freeze({
    async request(req: GuardRequest, opts?: RecordOptions): Promise<Recorded> {
      let response: GuardResponse;
      try {
        response = await guard.request(req);
      } catch (e) {
        return failed(req, e, opts);
      }
      try {
        return { response, line: ledger.record(response, opts) };
      } catch (e) {
        // Best effort: a RedactionError leaves the ledger untouched, so say that this response was dropped. If the
        // ledger itself is what failed, this fails too and the original error is the one that matters.
        try {
          ledger.recordFailure({ method: response.method, url: response.url }, e, opts);
        } catch {
          /* the first error is reported below */
        }
        throw e;
      }
    },
  });
}
