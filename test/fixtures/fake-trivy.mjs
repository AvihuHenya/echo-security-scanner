// Stands in for the Trivy CLI. The image argument selects the behaviour.
import { writeFileSync } from "node:fs";

const args = process.argv.slice(2);

if (args[0] === "version") {
  console.log(JSON.stringify({ Version: "0.0.0", VulnerabilityDB: {} }));
} else {
  const image = args.at(-1);
  const output = args[args.indexOf("--output") + 1];
  if (image === "missing:1") {
    console.error("FATAL image not found");
    process.exit(1);
  } else if (image === "hang:1") {
    setInterval(() => {}, 1000);
  } else if (image === "garbage:1") {
    writeFileSync(output, "not json");
  } else {
    writeFileSync(output, JSON.stringify({ args, temporaryDirectory: process.env.TMPDIR }));
  }
}
