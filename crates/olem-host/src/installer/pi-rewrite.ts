pi.on("tool_call", async (event, ctx) => {
    if (!active || event.toolName !== "bash") return;
    const command = event.input.command;
    if (typeof command !== "string" || /[|<>&;\n\r]/.test(command)) return;
    // The Rust hook is authoritative. Avoid spawning a process for unrelated commands.
    if (!/^\s*(?:cargo|python3?|pytest|npm|pnpm|yarn|npx|go|mvn|(?:\.[/\\])?(?:mvnw(?:\.cmd)?|gradlew(?:\.bat)?)|gradle|ctest|cat|head|tail|grep|rg|awk|sed)(?:\s|$)/.test(command)) return;
    if (/^\s*(?:cat|head|tail|grep|rg|awk|sed)\s/.test(command) && !/\.env/i.test(command)) return;
    const result = await hook(ctx, "pre-tool-use", { tool_name: "bash", tool_input: event.input });
    if (result?.updatedInput?.command) event.input.command = result.updatedInput.command;
  });
