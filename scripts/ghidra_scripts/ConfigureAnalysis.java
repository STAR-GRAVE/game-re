// Ghidra Headless pre-script: Disable analyzers that cause OOM on large x64 PGO binaries.
//@category GameRE

import ghidra.app.script.GhidraScript;
import java.util.Map;

public class ConfigureAnalysis extends GhidraScript {
    @Override
    public void run() throws Exception {
        Map<String, String> opts = getCurrentAnalysisOptionsAndValues(currentProgram);
        if (opts.containsKey("Create Address Tables")) {
            setAnalysisOption(currentProgram, "Create Address Tables", "false");
            println("[ConfigureAnalysis] Disabled 'Create Address Tables' (prevents AddressSet OOM on large binaries)");
        }
    }
}
