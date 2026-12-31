package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestPageCall_Check(t *testing.T) {
	many := map[string]string{}
	for i := range 41 {
		many[fmt.Sprint("v", i)] = ""
	}
	for name, c := range map[string]struct {
		call PageCall
		ok   bool
	}{
		"plain":              {PageCall{Page: "sprints", Action: "start_now", Row: "a/7", Values: map[string]string{"note": "one\ntwo\tthree"}}, true},
		"no values":          {PageCall{Page: "a", Action: "b"}, true},
		"no page":            {PageCall{Action: "b"}, false},
		"page is a path":     {PageCall{Page: "../x", Action: "b"}, false},
		"no action":          {PageCall{Page: "a"}, false},
		"long name":          {PageCall{Page: strings.Repeat("a", 41), Action: "b"}, false},
		"long row":           {PageCall{Page: "a", Action: "b", Row: strings.Repeat("r", 321)}, false},
		"NUL in the row":     {PageCall{Page: "a", Action: "b", Row: "a\x00"}, false},
		"too many values":    {PageCall{Page: "a", Action: "b", Values: many}, false},
		"name of a value":    {PageCall{Page: "a", Action: "b", Values: map[string]string{"A b": ""}}, false},
		"longest value":      {PageCall{Page: "a", Action: "b", Values: map[string]string{"v": strings.Repeat("é", 4000)}}, true},
		"too long a value":   {PageCall{Page: "a", Action: "b", Values: map[string]string{"v": strings.Repeat("é", 4001)}}, false},
		"escape in a value":  {PageCall{Page: "a", Action: "b", Values: map[string]string{"v": "\x1b[2J"}}, false},
		"value is not UTF-8": {PageCall{Page: "a", Action: "b", Values: map[string]string{"v": "\xff"}}, false},
	} {
		if err := c.call.Check(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
