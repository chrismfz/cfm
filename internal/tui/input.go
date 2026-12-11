package tui

import (
	tea "charm.land/bubbletea/v2"
)

// LineInput is a minimal one-line text input for a filter prompt: printable
// keys append, backspace deletes, enter accepts, esc cancels.
type LineInput struct {
	Prompt string
	Value  string
	Active bool
	before string // value when Start was called, restored on cancel
}

// Start activates the input, keeping its current value.
func (in *LineInput) Start() {
	in.Active = true
	in.before = in.Value
}

// InputResult says what a key did to an active input.
type InputResult int

const (
	InputEditing  InputResult = iota // still typing (Value may have changed)
	InputAccepted                    // enter: keep Value
	InputCanceled                    // esc: Value restored
)

// HandleKey applies one key press to an active input.
func (in *LineInput) HandleKey(k tea.KeyPressMsg) InputResult {
	switch k.String() {
	case "enter":
		in.Active = false
		return InputAccepted
	case "esc":
		in.Active = false
		in.Value = in.before
		return InputCanceled
	case "backspace":
		if r := []rune(in.Value); len(r) > 0 {
			in.Value = string(r[:len(r)-1])
		}
		return InputEditing
	case "ctrl+u":
		in.Value = ""
		return InputEditing
	}
	if t := k.Key().Text; t != "" {
		in.Value += t
	}
	return InputEditing
}

// View renders the prompt line, with a block cursor while active.
func (in *LineInput) View(th Theme, width int) string {
	s := th.Key.Render(in.Prompt) + in.Value
	if in.Active {
		s += "█"
	}
	return Fit(s, width)
}
