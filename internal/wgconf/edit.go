// SPDX-License-Identifier: MPL-2.0

package wgconf

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// PausedMark starts the lines of a paused peer. For WireGuard they are comments.
const PausedMark = "#hidvedo-paused: "

// Settings are the settings of one peer, with its preshared key. They never
// leave the agent.
type Settings struct {
	PublicKey, PresharedKey, Endpoint string
	AllowedIPs                        []string
	Keepalive                         int
}

// ErrNoPeer means that there is no such peer in the file.
var ErrNoPeer = errors.New("no such peer in the file")

// ErrTwice means that the peer is there more than once. Only a person can say which
// of them counts.
var ErrTwice = errors.New("this peer is in the file more than once")

// block finds the lines of a peer, from its [Peer] line to its last setting.
// Comments around it stay where they are: they may be about something else.
func block(lines []string, key string, paused bool) (from, to int, s Settings, err error) {
	from = -1
	for i := 0; i <= len(lines); i++ {
		text := ""
		if i < len(lines) {
			text = strings.TrimSuffix(lines[i], "\r")
			rest, marked := strings.CutPrefix(text, PausedMark)
			if marked != paused {
				if strings.TrimSpace(text) == "" || strings.HasPrefix(strings.TrimSpace(text), "#") {
					continue
				}
				rest = "[" // another section starts here
			}
			text, _, _ = strings.Cut(rest, "#")
			text = strings.TrimSpace(text)
			if text == "" {
				continue
			}
		}
		if i == len(lines) || strings.HasPrefix(text, "[") {
			if from >= 0 && s.PublicKey == key {
				return from, to, s, nil
			}
			from, s = -1, Settings{}
			if strings.EqualFold(text, "[peer]") {
				from, to = i, i+1
			}
			continue
		}
		if from < 0 {
			continue
		}
		to = i + 1
		k, v, _ := strings.Cut(text, "=")
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "publickey":
			s.PublicKey = v
		case "presharedkey":
			s.PresharedKey = v
		case "endpoint":
			s.Endpoint = v
		case "allowedips":
			for _, a := range splitList(v) {
				if r, ok := NormalizeRange(a); ok {
					s.AllowedIPs = append(s.AllowedIPs, r)
				}
			}
		case "persistentkeepalive":
			s.Keepalive, _ = strconv.Atoi(v)
		}
	}
	return 0, 0, Settings{}, ErrNoPeer
}

func edit(data []byte, key string, paused bool, change func([]string) []string) ([]byte, Settings, error) {
	lines := strings.Split(string(data), "\n")
	from, to, s, err := block(lines, key, paused)
	if err != nil {
		return nil, s, err
	}
	if rest, err := removeOne(data, key); err != nil {
		return nil, s, err
	} else if _, err := removeOne(rest, key); err == nil {
		return nil, s, ErrTwice
	}
	return []byte(strings.Join(slices.Concat(lines[:from], change(slices.Clone(lines[from:to])), lines[to:]), "\n")), s, nil
}

// PausedIPs are the addresses of a paused peer.
func PausedIPs(data []byte, key string) (out []string) {
	lines := strings.Split(string(data), "\n")
	for {
		_, to, s, err := block(lines, key, true)
		if err != nil {
			return out
		}
		out, lines = append(out, s.AllowedIPs...), lines[to:]
	}
}

// Remove takes a peer out of the file, also a paused one, and everywhere if it is
// there more than once. Otherwise it would be back at the next start.
func Remove(data []byte, key string) ([]byte, error) {
	out, err := removeOne(data, key)
	for err == nil {
		data = out
		out, err = removeOne(data, key)
		if errors.Is(err, ErrNoPeer) {
			return data, nil
		}
	}
	return nil, err
}

func removeOne(data []byte, key string) ([]byte, error) {
	lines := strings.Split(string(data), "\n")
	from, to, _, err := block(lines, key, false)
	if errors.Is(err, ErrNoPeer) {
		from, to, _, err = block(lines, key, true)
	}
	if err != nil {
		return nil, err
	}
	// The empty line in front belongs to the peer, otherwise they add up.
	empty := func(i int) bool { return strings.TrimSpace(lines[i]) == "" }
	if from > 0 && empty(from-1) && (to == len(lines) || empty(to)) {
		from--
	}
	return []byte(strings.Join(slices.Concat(lines[:from], lines[to:]), "\n")), nil
}

// Pause turns the lines of a peer into comments.
func Pause(data []byte, key string) ([]byte, Settings, error) {
	return edit(data, key, false, func(l []string) []string {
		for i := range l {
			l[i] = PausedMark + l[i]
		}
		return l
	})
}

// Resume turns the lines of a paused peer into settings again.
func Resume(data []byte, key string) ([]byte, Settings, error) {
	return edit(data, key, true, func(l []string) []string {
		for i := range l {
			l[i] = strings.TrimPrefix(l[i], PausedMark)
		}
		return l
	})
}

// Section is how a peer is written into the file.
func Section(name string, s Settings) string {
	var b strings.Builder
	b.WriteString("[Peer]\n")
	if name = CleanName(name); name != "" {
		b.WriteString("# " + name + "\n")
	}
	b.WriteString("PublicKey = " + s.PublicKey + "\n")
	if s.PresharedKey != "" {
		b.WriteString("PresharedKey = " + s.PresharedKey + "\n")
	}
	b.WriteString("AllowedIPs = " + strings.Join(s.AllowedIPs, ", ") + "\n")
	return b.String()
}

// Add puts a peer at the end of the file.
func Add(data []byte, name string, s Settings) []byte {
	text := strings.TrimRight(string(data), "\r\n\t ")
	return []byte(text + "\n\n" + Section(name, s))
}

// CleanName makes sure that a name stays one comment line.
func CleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 || r == '\u2028' || r == '\u2029' || r == '\ufffd' {
			return ' '
		}
		return r
	}, name))
	if r := []rune(name); len(r) > 100 {
		name = string(r[:100])
	}
	return name
}

// SetInterface sets a value in the [Interface] section, such as ListenPort. A
// second line with the same name goes away; everything else stays.
func SetInterface(data []byte, name, value string) []byte {
	nl := "\n"
	if strings.Contains(string(data), "\r\n") {
		nl = "\r\n"
	}
	line := name + " = " + value + nl
	var out strings.Builder
	inside, done := false, false
	at := -1 // right after "[Interface]"
	for raw := range strings.Lines(string(data)) {
		text, _, _ := strings.Cut(strings.TrimPrefix(raw, "\ufeff"), "#")
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "[") {
			inside = strings.EqualFold(text, "[interface]")
			out.WriteString(raw)
			if inside && at < 0 {
				at = out.Len()
			}
			continue
		}
		if k, _, _ := strings.Cut(text, "="); inside && strings.EqualFold(strings.TrimSpace(k), name) {
			if !done {
				out.WriteString(line)
				done = true
			}
			continue
		}
		out.WriteString(raw)
	}
	s := out.String()
	switch {
	case done:
	case at < 0:
		s = "[Interface]" + nl + line + nl + s
	default:
		s = s[:at] + line + s[at:]
	}
	return []byte(s)
}
