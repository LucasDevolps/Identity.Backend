#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESULTS="$ROOT/TestResults"
REPORT="$ROOT/coverage-report"
THRESHOLD="${COVERAGE_LINE_THRESHOLD:-90}"

rm -rf "$RESULTS" "$REPORT"
cd "$ROOT"
dotnet tool restore >/dev/null

COVERLET_ARGS=(
  --coverlet
  --coverlet-output-format cobertura
  --coverlet-include "[Identity.*]*"
  --coverlet-exclude "[Identity.*Tests]*"
  --coverlet-exclude-by-file "**/Persistence/Migrations/*.cs"
  --coverlet-exclude-by-attribute GeneratedCodeAttribute
  --coverlet-exclude-by-attribute CompilerGeneratedAttribute
  --report-trx
)

for project in tests/Identity.UnitTests tests/Identity.IntegrationTests; do
  name="$(basename "$project")"
  dotnet test --project "$project" --configuration "${CONFIGURATION:-Debug}" --no-build \
    --results-directory "$RESULTS/$name" -- "${COVERLET_ARGS[@]}"
done

dotnet reportgenerator \
  -reports:"$RESULTS/**/coverage.cobertura*.xml" \
  -targetdir:"$REPORT" \
  -reporttypes:"Html;Cobertura;TextSummary;JsonSummary;MarkdownSummaryGithub" \
  -filefilters:"-**/Persistence/Migrations/*.cs"

cat "$REPORT/Summary.txt"

python3 - "$REPORT/Summary.json" "$THRESHOLD" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))["summary"]
line = float(summary["linecoverage"])
branch = float(summary.get("branchcoverage") or 0)
threshold = float(sys.argv[2])
print(f"Line coverage: {line:.2f}% | Branch coverage: {branch:.2f}% | Required line coverage: {threshold:.0f}%")
if line < threshold:
    print(f"::error::Line coverage {line:.2f}% is below the required {threshold:.0f}%")
    sys.exit(1)
PY
