// Package tui is the shared toolkit for CFM's terminal UIs on Bubble Tea v2
// and Lip Gloss v2: a sortable, filterable table, a scrollable modal, a
// help overlay, a one-line input, panels, sparklines and the colour theme.
//
// It replaces gizak/termui (last release 2019) one TUI at a time;
// `cfm mysqltop` is the first user. The pieces hold no I/O and no timers:
// a TUI's model owns its data fetching and feeds plain rows and strings in,
// so every piece is testable without a terminal.
//
// Rendering helpers take the width and height they may fill and return
// exactly that many lines (never wider than width), so a caller can stack
// them with lipgloss.JoinVertical without its own clipping.
package tui
