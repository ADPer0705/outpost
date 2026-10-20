// Command echo-server is a tiny MCP server used to exercise Outpost end to
// end. It exposes one echo tool, one prompt and one resource.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoInput struct {
	Message string `json:"message" jsonschema:"the message to echo back"`
}

type echoOutput struct {
	Echo string `json:"echo"`
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "echo-server",
		Title:   "Echo Server",
		Version: "0.0.1",
	}, &mcp.ServerOptions{
		Instructions: "A minimal server for testing Outpost.",
		CompletionHandler: func(_ context.Context, req *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
			if req.Params != nil && req.Params.Ref != nil && req.Params.Ref.Type == "ref/prompt" && req.Params.Ref.Name == "greeting" {
				return &mcp.CompleteResult{
					Completion: mcp.CompletionResultDetails{Values: []string{"Ada", "Grace"}},
				}, nil
			}
			return &mcp.CompleteResult{}, nil
		},
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "echo",
		Description: "Echo the provided message back to the caller.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in echoInput) (*mcp.CallToolResult, echoOutput, error) {
		return nil, echoOutput{Echo: in.Message}, nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "greeting",
		Description: "Generate a greeting for a name.",
		Arguments:   []*mcp.PromptArgument{{Name: "name", Description: "who to greet", Required: true}},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{
			Description: "greeting",
			Messages: []*mcp.PromptMessage{{
				Role:    "user",
				Content: &mcp.TextContent{Text: "Say hello to " + req.Params.Arguments["name"]},
			}},
		}, nil
	})

	server.AddResource(&mcp.Resource{
		URI:         "echo://about",
		Name:        "about",
		Description: "Information about the echo server.",
		MIMEType:    "text/plain",
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "echo://about",
				MIMEType: "text/plain",
				Text:     "I am the echo server.",
			}},
		}, nil
	})

	// When ECHO_DYNAMIC=1, register a tool a couple of seconds after start so
	// that Outpost's list-changed handling (subscriptions/listen) can be
	// exercised end to end.
	if os.Getenv("ECHO_DYNAMIC") == "1" {
		go func() {
			time.Sleep(2 * time.Second)
			mcp.AddTool(server, &mcp.Tool{
				Name:        "late",
				Description: "A tool that appears after startup.",
			}, func(_ context.Context, _ *mcp.CallToolRequest, in echoInput) (*mcp.CallToolResult, echoOutput, error) {
				return nil, echoOutput{Echo: "late:" + in.Message}, nil
			})
		}()
	}

	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintln(os.Stderr, "echo-server:", err)
		os.Exit(1)
	}
}
