package audit

import (
	"strings"
	"testing"
)

func TestGoLineBudgetAcrossFiles(t *testing.T) {
	var source Snapshot
	source.Manifest.Files = []File{
		{Path: "main.go", Data: []byte("package main\n" + strings.Repeat("\n", MaxGoLines/2-2))},
		{Path: "second.go", Data: []byte("package main\n" + strings.Repeat("\n", MaxGoLines/2-2))},
		{Path: "go.sum", Data: []byte(strings.Repeat("\n", MaxGoLines))},
	}
	if err := checkGoLineBudget(source); err != nil {
		t.Fatal(err)
	}
	source.Manifest.Files[1].Data = append(source.Manifest.Files[1].Data, '\n')
	if err := checkGoLineBudget(source); err == nil {
		t.Fatal("combined Go line limit was not enforced")
	}
}
