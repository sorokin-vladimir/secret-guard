package ojson

import (
	"strings"
	"testing"
)

func TestRoundTripKeepsKeyOrderAndValues(t *testing.T) {
	src := `{
  "zeta": 1,
  "alpha": {
    "b": [true, null, "x", 2.50],
    "a": "<html>"
  },
  "empty": {}
}
`
	v, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "zeta": 1,
  "alpha": {
    "b": [
      true,
      null,
      "x",
      2.50
    ],
    "a": "<html>"
  },
  "empty": {}
}
`
	if string(out) != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
}

func TestSetReplacesInPlaceAndAppendsNewKeys(t *testing.T) {
	v, err := Parse([]byte(`{"a": 1, "b": 2}`))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	obj.Set("a", "one")
	obj.Set("c", true)
	out, _ := Encode(obj)
	if got := strings.Join(strings.Fields(string(out)), " "); got != `{ "a": "one", "b": 2, "c": true }` {
		t.Errorf("got %s", got)
	}
}

func TestChildCreatesMissingObject(t *testing.T) {
	obj := NewObject()
	obj.Child("sandbox").Child("filesystem").Set("denyWrite", []any{"x"})
	out, _ := Encode(obj)
	if !strings.Contains(string(out), `"denyWrite": [`) {
		t.Errorf("got %s", out)
	}
}

func TestStringsUnionKeepsOrderWithoutDuplicates(t *testing.T) {
	v, _ := Parse([]byte(`{"deny": ["Read(a)", 5, "Read(b)"]}`))
	obj := v.(*Object)
	added := obj.AddStrings("deny", []string{"Read(b)", "Read(c)"})
	if added != 1 {
		t.Errorf("added %d", added)
	}
	got, _ := obj.Get("deny")
	if len(got.([]any)) != 4 {
		t.Errorf("got %v", got)
	}
}

func TestTopLevelMustBeAnObject(t *testing.T) {
	if _, err := Parse([]byte(`[1, 2]`)); err == nil {
		t.Error("settings files are objects")
	}
}
