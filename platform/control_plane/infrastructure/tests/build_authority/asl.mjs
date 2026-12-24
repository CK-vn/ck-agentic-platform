// Checks a state machine definition read from stdin with asl-validator: schema, paths, reachability.
import aslValidator from "asl-validator";
import { readFileSync } from "node:fs";

const { isValid, errorsText } = aslValidator(JSON.parse(readFileSync(0, "utf8")), { checkPaths: true, checkArn: true });
if (!isValid) {
  console.error(errorsText("\n"));
  process.exit(1);
}
