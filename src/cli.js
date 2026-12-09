#!/usr/bin/env node
import { auditUrl, formatReport } from "./audit.js";

function usage() {
  console.log("HTTP Security Headers Audit\n\nUsage:\n  http-security-headers <url> [--json] [--timeout=10000]\n  node src/cli.js https://example.com\n\nOptions:\n  --json             Print machine-readable JSON.\n  --timeout=<ms>     Request timeout from 1 to 120000 milliseconds.\n  --help             Show this help message.\n\nOnly HTTP and HTTPS URLs are supported. The tool sends one GET request\nand inspects response headers; it does not crawl pages or test vulnerabilities.\n");
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) return usage();

  const json = args.includes("--json");
  const timeoutArg = args.find((arg) => arg.startsWith("--timeout="));
  const timeoutMs = timeoutArg ? Number(timeoutArg.slice("--timeout=".length)) : 10000;
  const url = args.find((arg) => !arg.startsWith("--"));

  if (!url) {
    usage();
    process.exitCode = 2;
    return;
  }

  try {
    const report = await auditUrl(url, { timeoutMs });
    console.log(json ? JSON.stringify(report, null, 2) : formatReport(report));
    if (report.summary.errors > 0 || report.summary.warnings > 0) process.exitCode = 1;
  } catch (error) {
    console.error("Audit failed: " + error.message);
    process.exitCode = 2;
  }
}

main();
