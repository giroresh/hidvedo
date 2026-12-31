// SPDX-License-Identifier: MPL-2.0

// Package api contains the description of the API.
package api

import _ "embed"

// Spec is openapi.yaml.
//
//go:embed openapi.yaml
var Spec []byte
