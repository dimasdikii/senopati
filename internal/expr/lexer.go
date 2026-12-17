package expr

import (
	"fmt"
	"strconv"
	"strings"
)

type kind int

const (
	tEOF kind = iota
	tWord
	tString
	tPunct
)

type token struct {
	kind kind
	text string
	pos  int
}

// Error is a syntax or type error with the byte offset it was found at.
type Error struct {
	Pos int    `json:"pos"`
	Msg string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("posisi %d: %s", e.Pos+1, e.Msg) }

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("._:/$-", c) >= 0
}

func lex(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"':
			end := i + 1
			for end < len(s) && s[end] != '"' {
				if s[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(s) {
				return nil, &Error{i, "tanda kutip tidak ditutup"}
			}
			// Keep unknown escapes such as \. verbatim: they are common in patterns.
			v, err := unescape(s[i+1 : end])
			if err != nil {
				return nil, &Error{i, err.Error()}
			}
			out = append(out, token{tString, v, i})
			i = end + 1
		case c == 'r' && i+1 < len(s) && s[i+1] == '"':
			end := strings.IndexByte(s[i+2:], '"')
			if end < 0 {
				return nil, &Error{i, "tanda kutip tidak ditutup"}
			}
			out = append(out, token{tString, s[i+2 : i+2+end], i})
			i += end + 3
		case isWord(c):
			j := i
			for j < len(s) && isWord(s[j]) {
				j++
			}
			out = append(out, token{tWord, s[i:j], i})
			i = j
		default:
			if i+1 < len(s) {
				switch two := s[i : i+2]; two {
				case "==", "!=", "<=", ">=", "&&", "||", "^^":
					out = append(out, token{tPunct, two, i})
					i += 2
					continue
				}
			}
			if strings.IndexByte("()[]{},!<>~*", c) < 0 {
				return nil, &Error{i, fmt.Sprintf("karakter tidak dikenal %q", c)}
			}
			out = append(out, token{tPunct, string(c), i})
			i++
		}
	}
	return append(out, token{tEOF, "", len(s)}), nil
}

func unescape(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case '"', '\\':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'x':
			if i+2 >= len(s) {
				return "", fmt.Errorf(`escape \x butuh dua digit heksadesimal`)
			}
			n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", fmt.Errorf(`escape \x butuh dua digit heksadesimal`)
			}
			b.WriteByte(byte(n))
			i += 2
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String(), nil
}
