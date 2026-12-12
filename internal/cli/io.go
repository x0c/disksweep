package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"disksweep/internal/types"
)

type IOContext struct {
	StdinIsTTY  bool
	StdoutIsTTY bool
	JSONMode    bool
	PrettyJSON  bool
	NoColor     bool
	NoInput     bool
	Version     string
	Commit      string
	Started     time.Time
	Stdout      io.Writer
	Stderr      io.Writer
}

func DetectIO(forceJSON, prettyJSON, noColor, noInput bool, version, commit string) IOContext {
	stdinTTY := isCharDevice(os.Stdin)
	stdoutTTY := isCharDevice(os.Stdout)

	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		noColor = true
	}
	jsonMode := forceJSON || !stdoutTTY
	nonInteractive := noInput || !stdinTTY || !stdoutTTY

	return IOContext{
		StdinIsTTY:  stdinTTY,
		StdoutIsTTY: stdoutTTY,
		JSONMode:    jsonMode,
		PrettyJSON:  prettyJSON || stdoutTTY,
		NoColor:     noColor,
		NoInput:     nonInteractive,
		Version:     version,
		Commit:      commit,
		Started:     time.Now(),
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	}
}

func isCharDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (ic IOContext) WriteSuccess(data any, partial bool) int {
	meta := types.Meta{
		Version:    ic.Version,
		Commit:     ic.Commit,
		DurationMs: time.Since(ic.Started).Milliseconds(),
		Partial:    partial,
	}
	env := types.Envelope{
		OK:    true,
		Data:  data,
		Error: nil,
		Meta:  meta,
	}
	enc := json.NewEncoder(ic.Stdout)
	enc.SetEscapeHTML(false)
	if ic.PrettyJSON {
		enc.SetIndent("", "  ")
	}
	_ = enc.Encode(env)
	if partial {
		return types.ExitPartial
	}
	return types.ExitSuccess
}

func (ic IOContext) WriteError(code string, retryable bool, message, hint string, ctx map[string]any, nextCmds []string) int {
	exitCode := types.ExitCodeForError(code)
	if ic.JSONMode {
		env := types.Envelope{
			OK:   false,
			Data: nil,
			Error: &types.ErrorBody{
				Code:         code,
				Retryable:    retryable,
				Message:      message,
				Hint:         hint,
				Context:      ctx,
				NextCommands: nextCmds,
			},
			Meta: types.Meta{
				Version:    ic.Version,
				Commit:     ic.Commit,
				DurationMs: time.Since(ic.Started).Milliseconds(),
			},
		}
		enc := json.NewEncoder(ic.Stdout)
		enc.SetEscapeHTML(false)
		if ic.PrettyJSON {
			enc.SetIndent("", "  ")
		}
		_ = enc.Encode(env)
		return exitCode
	}

	_, _ = fmt.Fprintf(ic.Stderr, "Error [%s]: %s\n", code, message)
	if hint != "" {
		_, _ = fmt.Fprintf(ic.Stderr, "Hint: %s\n", hint)
	}
	for _, cmd := range nextCmds {
		_, _ = fmt.Fprintf(ic.Stderr, "Next: %s\n", cmd)
	}
	return exitCode
}

func (ic IOContext) Color(ansiCode, text string) string {
	if ic.NoColor || !ic.StdoutIsTTY {
		return text
	}
	return "\033[" + ansiCode + "m" + text + "\033[0m"
}

func RenderTable(w io.Writer, headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, r := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
}
