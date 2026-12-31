package conformance

import (
	"os"
	"path/filepath"
	"testing"

	"rampart/internal/integrations/lua"
)

func TestConformance_Lua(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(`{"results":[{"file":"vuln.py","line":10,"rule":"B307","text":"Use of eval","level":"HIGH"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := lua.NewLuaParserFromSpec("house-rules", []byte(`
spec:
  category: sast
  detect:
    filenames: ["*.json"]
    probes:
      - jsonHasKeys: ["results"]
  script: |
    function parse(input, emit)
      for _, r in ipairs(json.decode(input).results) do
        emit({rule_id = r.rule, title = r.text, severity = r.level, location = {code = {file_path = r.file, start_line = r.line}}})
      end
    end
`))
	if err != nil {
		t.Fatal(err)
	}
	RunSuite(t, p, dir)
}
