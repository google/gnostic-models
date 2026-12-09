// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compiler

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestContextDescription(t *testing.T) {
	root := NewContext("$root", nil, nil)
	if got := NewContext("A", nil, NewContext("definitions", nil, root)).Description(); got != "$root.definitions.A" {
		t.Fatalf("Description() = %q, want $root.definitions.A", got)
	}

	var ctx *Context
	for i := 0; i < 2000; i++ {
		ctx = NewContext(fmt.Sprintf("c%d", i), nil, ctx)
	}
	got := ctx.Description()
	if !strings.HasPrefix(got, "....c1936.") || !strings.HasSuffix(got, ".c1999") {
		t.Fatalf("deep Description() = %q", got)
	}

	longParent := NewContext(strings.Repeat("a", maxContextDescriptionBytes+100), nil, root)
	if got := NewContext("leaf", nil, longParent).Description(); got != "....leaf" {
		t.Fatalf("long-parent Description() = %q, want ....leaf", got)
	}
}

func TestErrorGroupError(t *testing.T) {
	var typedNil *ErrorGroup
	g := &ErrorGroup{Errors: []error{nil, typedNil, errors.New("e0"), errors.New("e1")}}
	if got := g.Error(); got != "e0\ne1" {
		t.Fatalf("Error() = %q, want %q", got, "e0\ne1")
	}

	var err error = errors.New("e2000")
	for i := 1999; i >= 0; i-- {
		err = NewErrorGroupOrNil([]error{fmt.Errorf("e%d", i), err})
	}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != maxErrorGroupRender+1 || lines[0] != "e0" || lines[99] != "e99" || lines[100] != "... and 1901 more errors" {
		t.Fatalf("nested Error() lines=%d first=%q last=%q", len(lines), lines[0], lines[len(lines)-1])
	}

	large := errors.New(strings.Repeat("x", maxErrorGroupBytes))
	bounded := &ErrorGroup{Errors: []error{large, errors.New("omitted")}}
	if got := bounded.Error(); !strings.HasSuffix(got, "\n... and 1 more error") || len(got) > maxErrorGroupBytes+64 {
		t.Fatalf("byte-capped Error() len=%d", len(got))
	}
}
