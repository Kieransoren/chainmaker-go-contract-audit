package audit

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const quotedLineInstruction = "Copy actual source_lines entries exactly as evidence; they index source lines and are not vulnerability labels."
const compactLineInstruction = "Use source_line_index entries [file, [[line,start_byte,end_byte],...]] and the exact original source text in files to fill the evidence fields. Keep full source indentation. Index positions are not findings."

// Build the index only if every supplied row can be reconstructed from the
// complete, byte-identical Go sources, in order. Newlines and offsets follow
// sourceInput, including its treatment of CRLF and a last line without LF.
func compactDiscoveryLines(source Snapshot, prompt string, data map[string]interface{}) (string, map[string]interface{}, bool) {
	rows, ok := data["source_lines"].([]Evidence)
	if !ok || len(rows) == 0 || strings.Count(prompt, indexedDiscoveryOutput) != 1 {
		return prompt, data, false
	}
	files, ok := data["files"].([]map[string]string)
	_, present := data["source_line_index"]
	if !ok || present || len(files) == 0 {
		return prompt, data, false
	}
	index := make([][2]interface{}, 0, len(files))
	fileIndex, rowIndex := 0, 0
	for _, f := range source.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		if fileIndex == len(files) || files[fileIndex]["path"] != f.Path {
			return prompt, data, false
		}
		body := files[fileIndex]["source"]
		if body != string(f.Data) || !utf8.ValidString(body) {
			return prompt, data, false
		}
		fileIndex++
		var positions [][3]int
		for offset, line := 0, 1; offset < len(body); line++ {
			remainder := body[offset:]
			length := strings.IndexByte(remainder, '\n')
			if length < 0 {
				length = len(remainder)
			}
			quote := remainder[:length]
			if strings.TrimSpace(quote) != "" {
				end := offset + length
				expected := Evidence{File: f.Path, Start: offset, End: end, StartLine: line, EndLine: line, Quote: quote}
				if rowIndex == len(rows) || rows[rowIndex] != expected {
					return prompt, data, false
				}
				positions = append(positions, [3]int{line, offset, end})
				rowIndex++
			}
			offset += length + 1
		}
		if len(positions) != 0 {
			index = append(index, [2]interface{}{f.Path, positions})
		}
	}
	if fileIndex != len(files) || rowIndex != len(rows) {
		return prompt, data, false
	}
	updated := strings.Replace(prompt, quotedLineInstruction, compactLineInstruction, 1)
	itemBytes, err := json.Marshal(rows)
	indexBytes, indexErr := json.Marshal(index)
	// Preserve the familiar verbatim citation format on small requests.
	// Switch when the saving alone frees a quarter of the input byte budget.
	saving := len(itemBytes) - len(indexBytes) - (len(updated) - len(prompt)) - (len("source_line_index") - len("source_lines"))
	if err != nil || indexErr != nil || saving < qualityInputByteLimit/4 {
		return prompt, data, false
	}
	out := make(map[string]interface{}, len(data))
	for key, value := range data {
		if key != "source_lines" {
			out[key] = value
		}
	}
	out["source_line_index"] = index
	return updated, out, true
}
