package main

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestHostOverrides(t *testing.T) {
	hosts, err := parseHosts("Example.COM=104.21.31.104,172.67.176.54;other.example=2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(nil, time.Second)
	r.hosts = hosts
	got, err := r.LookupHost(context.Background(), "EXAMPLE.com.")
	if err != nil || !reflect.DeepEqual(got, []string{"104.21.31.104", "172.67.176.54"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	got[0] = "modified"
	again, _ := r.LookupHost(context.Background(), "example.com")
	if again[0] != "104.21.31.104" {
		t.Fatal("lookup exposed internal slice")
	}
	for _, bad := range []string{"x=bad", "=1.1.1.1", "x=1.1.1.1;x=8.8.8.8", "x=1.1.1.1,"} {
		if _, err := parseHosts(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
