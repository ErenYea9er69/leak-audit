import type { AuditReport, ReportSeverity } from "../report/types.js";
import { VERSION } from "../version.js";

// Exports an AuditReport as valid SARIF 2.1.0 for GitHub Code Scanning CI gates.

const toSarifLevel = (s: ReportSeverity): "error" | "warning" | "note" => {
  if (s === "critical" || s === "high") return "error";
  if (s === "medium") return "warning";
  return "note";
};

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: {
    tool: {
      driver: {
        name: string;
        version: string;
        rules: {
          id: string;
          shortDescription: { text: string };
          helpUri?: string;
          defaultConfiguration: { level: "error" | "warning" | "note" };
        }[];
      };
    };
    results: {
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: {
        physicalLocation: {
          artifactLocation: { uri: string };
        };
      }[];
      properties: {
        findingId: string;
        phase: string;
        grade: string;
        severity: string;
        cwe: string;
      };
    }[];
  }[];
}

export function toSarif(report: AuditReport): SarifLog {
  const rulesMap = new Map<string, SarifLog["runs"][0]["tool"]["driver"]["rules"][0]>();
  const results: SarifLog["runs"][0]["results"] = [];

  for (const f of report.findings) {
    const ruleId = `stranger-test/${f.phase}/${f.cwe}`;
    if (!rulesMap.has(ruleId)) {
      const cweNum = f.cwe.replace(/^CWE-/, "");
      rulesMap.set(ruleId, {
        id: ruleId,
        shortDescription: { text: `${f.phase}: ${f.cwe}` },
        ...(/^\d+$/.test(cweNum) ? { helpUri: `https://cwe.mitre.org/data/definitions/${cweNum}.html` } : {}),
        defaultConfiguration: { level: toSarifLevel(f.severity) },
      });
    }
    results.push({
      ruleId,
      level: toSarifLevel(f.severity),
      message: { text: `[${f.grade}/${f.severity.toUpperCase()}] ${f.title} — ${f.impact}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.object.replace(/\\/g, "/") },
          },
        },
      ],
      properties: {
        findingId: f.id,
        phase: f.phase,
        grade: f.grade,
        severity: f.severity,
        cwe: f.cwe,
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "stranger-test",
            version: VERSION,
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
