package output

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	colorReset   = "\033[0m"
	colorRed     = "\033[31m"
	colorGreen   = "\033[32m"
	colorYellow  = "\033[33m"
	colorCyan    = "\033[36m"
	colorBold    = "\033[1m"
	colorBoldRed = "\033[1;31m"
)

// Infof prints informational messages to stderr.
func Infof(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// Errorf prints error messages to stderr.
func Errorf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, colorRed+"Error: "+format+colorReset+"\n", args...)
}

// PrintJSON outputs data as indented JSON to stdout.
func PrintJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// PrintTable renders rows as an aligned table with headers.
func PrintTable(headers []string, rows [][]string) {
	if len(rows) == 0 {
		Infof("No results found.")
		return
	}

	// Calculate column widths.
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	// Print header.
	for i, h := range headers {
		fmt.Printf("%-*s  ", widths[i], h)
		_ = i
	}
	fmt.Println()

	// Separator.
	for i, w := range widths {
		fmt.Print(strings.Repeat("─", w))
		if i < len(widths)-1 {
			fmt.Print("──")
		}
	}
	fmt.Println()

	// Print rows.
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				fmt.Printf("%-*s  ", widths[i], cell)
			}
		}
		fmt.Println()
	}
}

// ColorPriority returns the priority string with ANSI color.
func ColorPriority(priority string) string {
	switch strings.ToLower(priority) {
	case "critical":
		return colorBoldRed + strings.ToUpper(priority) + colorReset
	case "high":
		return colorRed + strings.ToUpper(priority) + colorReset
	case "medium":
		return colorYellow + strings.ToUpper(priority) + colorReset
	case "low":
		return colorGreen + strings.ToUpper(priority) + colorReset
	default:
		return priority
	}
}

// ColorSeverity returns the severity string with ANSI color.
func ColorSeverity(severity string) string {
	return ColorPriority(severity)
}

// Bold returns a bold string.
func Bold(s string) string {
	return colorBold + s + colorReset
}

// Cyan returns a cyan string.
func Cyan(s string) string {
	return colorCyan + s + colorReset
}

// PrintKeyValue prints a labeled value with alignment.
func PrintKeyValue(label string, value string) {
	fmt.Printf("  %-14s %s\n", label+":", value)
}

// PrintSection prints a section header.
func PrintSection(title string) {
	fmt.Printf("\n%s\n", Bold(title))
}

// PrintBullet prints a bulleted item.
func PrintBullet(text string) {
	fmt.Printf("  • %s\n", text)
}
