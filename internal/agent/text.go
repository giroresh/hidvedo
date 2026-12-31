// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"strings"

	"hidvedo/internal/wgconf"
)

// English texts for the terminal. The web page has its own translations for
// the same codes.
var texts = map[string]string{
	"file_missing":               "There is no WireGuard file for this interface.",
	"file_not_permitted":         "The WireGuard file may not be read. Try it as root.",
	"file_unreadable":            "The WireGuard file can't be read, see the log.",
	"interface_down":             "The interface isn't running.",
	"state_not_permitted":        "The running state may not be read. Try it as root.",
	"state_unreadable":           "The running state can't be read, see the log.",
	"unknown_section":            "Line {line}: unknown section. It stays as it is.",
	"unknown_line":               "Line {line}: {key} isn't known here. It stays as it is.",
	"line_not_understood":        "Line {line}: can't be understood.",
	"value_invalid":              "Line {line}: the value of {key} isn't valid.",
	"private_key_invalid":        "Line {line}: this isn't a valid private key.",
	"public_key_invalid":         "Line {line}: this isn't a valid public key.",
	"preshared_key_invalid":      "Line {line}: this isn't a valid preshared key.",
	"save_config_on":             "Line {line}: SaveConfig is on. WireGuard overwrites the file when it stops.",
	"commands_read_only":         "The file runs {count} command(s) as root. They can only be changed in the file itself.",
	"private_key_not_in_file":    "The private key isn't in the file. A command probably loads it.",
	"peer_without_key":           "Line {line}: this device has no valid public key.",
	"peer_twice":                 "Line {line}: this device is already in line {first_line}.",
	"range_twice":                "Line {line}: {range} already belongs to the device in line {first_line}. Only the last one gets it.",
	"port_differs":               "The port is {file} in the file, but {running} is running.",
	"private_key_only_running":   "The private key is only in the running state. The file must not be applied as it is.",
	"peer_not_running":           "{name}: in the file, but not running.",
	"peer_not_in_file":           "{public_key}: running, but not in the file. It would be gone after a restart, unless a command adds it.",
	"allowed_ips_differ":         "{name}: other addresses are running than in the file.",
	"keepalive_differs":          "{name}: PersistentKeepalive differs.",
	"preshared_key_not_running":  "{name}: the preshared key from the file isn't running.",
	"preshared_key_only_running": "{name}: the preshared key is only in the running state, not in the file.",
}

// Text explains a notice in English.
func Text(n wgconf.Notice) string {
	s, ok := texts[n.Code]
	if !ok {
		return n.Code
	}
	for k, v := range n.Params {
		if k == "name" && v == "" {
			v = n.Params["public_key"]
		}
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}
