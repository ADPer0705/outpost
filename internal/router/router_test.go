package router

import "testing"

func TestToolAndPromptRouting(t *testing.T) {
	r := New("__")
	r.Rebuild(
		[]Route{{Server: "my_server", Original: "create"}, {Server: "gh", Original: "list"}},
		[]Route{{Server: "gh", Original: "review"}},
		nil,
		nil,
	)

	// A server name containing the separator must still resolve correctly.
	if got := r.ExposeTool("my_server", "create"); got != "my_server__create" {
		t.Fatalf("ExposeTool = %q", got)
	}
	rt, ok := r.ResolveTool("my_server__create")
	if !ok || rt.Server != "my_server" || rt.Original != "create" {
		t.Fatalf("ResolveTool = %+v, %v", rt, ok)
	}
	if _, ok := r.ResolveTool("gh__missing"); ok {
		t.Fatal("resolved an unregistered tool")
	}

	if got := r.ExposePrompt("gh", "review"); got != "gh__review" {
		t.Fatalf("ExposePrompt = %q", got)
	}
	if rt, ok := r.ResolvePrompt("gh__review"); !ok || rt.Original != "review" {
		t.Fatalf("ResolvePrompt = %+v, %v", rt, ok)
	}
}

func TestResourceRouting(t *testing.T) {
	r := New("__")
	orig := "file:///srv/data/report.txt"
	r.Rebuild(nil, nil, []Route{{Server: "fs", Original: orig}}, nil)

	exposed := r.ExposeResource("fs", orig)
	if exposed != "outpost://fs/file:///srv/data/report.txt" {
		t.Fatalf("ExposeResource = %q", exposed)
	}
	rt, ok := r.ResolveResource(exposed)
	if !ok || rt.Server != "fs" || rt.Original != orig {
		t.Fatalf("ResolveResource = %+v, %v", rt, ok)
	}
}

func TestResourceTemplateMatching(t *testing.T) {
	r := New("__")
	r.Rebuild(nil, nil, nil, []Route{{Server: "fs", Original: "file:///{+path}"}})

	rt, ok := r.ResolveResource("outpost://fs/file:///srv/data/report.txt")
	if !ok {
		t.Fatal("expected a registered template to resolve")
	}
	if rt.Server != "fs" || rt.Original != "file:///srv/data/report.txt" {
		t.Fatalf("route = %+v", rt)
	}

	tmpl, ok := r.ResolveResourceTemplate("outpost://fs/file:///{+path}")
	if !ok || tmpl.Server != "fs" || tmpl.Original != "file:///{+path}" {
		t.Fatalf("template route = %+v, %v", tmpl, ok)
	}
	if _, ok := r.ResolveResourceTemplate("outpost://fs/file:///srv/data/report.txt"); ok {
		t.Fatal("concrete URI resolved as a template")
	}

	if _, ok := r.ResolveResource("outpost://fs/http://example.com/x"); ok {
		t.Fatal("resolved a URI that matches no template")
	}
	if _, ok := r.ResolveResource("http://example.com/x"); ok {
		t.Fatal("resolved a foreign URI")
	}
}

func TestResourceTemplateFallbackRequiresTemplate(t *testing.T) {
	r := New("__")
	r.Rebuild(nil, nil, nil, nil)
	if _, ok := r.ResolveResource("outpost://fs/file:///{path}"); ok {
		t.Fatal("resolved a template URI without a registered template")
	}
}

func TestSplitResource(t *testing.T) {
	server, original, ok := SplitResource("outpost://a/b/c")
	if !ok || server != "a" || original != "b/c" {
		t.Fatalf("SplitResource = %q %q %v", server, original, ok)
	}
	if _, _, ok := SplitResource("outpost://no-slash"); ok {
		t.Fatal("expected failure for missing path")
	}
}
