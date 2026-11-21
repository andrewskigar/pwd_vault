// Package clipboard is the driven adapter for cli.Clipboard: the operating
// system clipboard as plain text, without cgo.
//
// The API is identical on every OS: New returns a *System whose Set puts text
// on the clipboard and whose Get reads it back. Set with "" clears the
// clipboard. Windows uses the Win32 clipboard directly and marks the data as
// excluded from clipboard history, cloud clipboard sync and clipboard
// monitors; macOS, Linux and the BSDs run the platform's clipboard tools.
//
// The text is a secret: it never appears in an error message, on a command
// line or in a log.
package clipboard
