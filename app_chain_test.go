package main

import "testing"

// The chain probe log line must name the front actually carrying
// the chain; chainFrontName is the tag->name mapping behind it.
func TestChainFrontName(t *testing.T) {
	fronts := []string{"JP日本高速04", "JP日本高速01", "HK香港高速02"}
	for tag, want := range map[string]string{
		"front-0": "JP日本高速04",
		"front-1": "JP日本高速01",
		"front-2": "HK香港高速02",
		"front-3": "", // out of range: never guess
		"front":   "", // urltest group tag itself
		"":        "",
		"proxy":   "",
	} {
		if got := chainFrontName(tag, fronts); got != want {
			t.Errorf("chainFrontName(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestCurrentChainFrontSingle(t *testing.T) {
	name, mode := currentChainFront([]string{"JP日本高速04"}, "secret")
	if name != "JP日本高速04" || mode != "single" {
		t.Errorf("single front = %q/%q, want JP日本高速04/single", name, mode)
	}
}
