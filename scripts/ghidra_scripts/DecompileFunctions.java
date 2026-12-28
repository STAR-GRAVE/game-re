// Ghidra Headless script: Decompile one or more functions by RVA and emit C pseudocode + Xrefs.
// Args: <output_dir> <rva1> [rva2 ...] (each arg may also be comma-separated)
//@category GameRE

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class DecompileFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: DecompileFunctions.java <output_dir> <rva1> [rva2 ...]");
            return;
        }
        File outDir = new File(args[0]);
        outDir.mkdirs();
        List<String> rvaTokens = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            for (String tok : args[i].split(",")) {
                String clean = tok.trim();
                if (!clean.isEmpty()) {
                    rvaTokens.add(clean);
                }
            }
        }

        DecompInterface decomp = new DecompInterface();
        try {
            decomp.openProgram(currentProgram);
            long imageBase = currentProgram.getImageBase().getOffset();

            for (String clean : rvaTokens) {
                if (clean.startsWith("0x") || clean.startsWith("0X")) {
                    clean = clean.substring(2);
                }
                long rva = Long.parseUnsignedLong(clean, 16);
                Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(imageBase + rva);
                Function fn = getFunctionContaining(addr);
                if (fn == null) {
                    fn = createFunction(addr, String.format("sub_%X", rva));
                }

                StringBuilder sb = new StringBuilder();
                sb.append("// Binary: ").append(currentProgram.getName()).append("\n");
                sb.append(String.format("// Requested RVA: 0x%X (VA: 0x%X)\n", rva, imageBase + rva));
                if (fn == null) {
                    sb.append("// ERROR: No function at address.\n");
                } else {
                    long fnRva = fn.getEntryPoint().getOffset() - imageBase;
                    sb.append(String.format("// Function: %s @ RVA 0x%X (size: %d bytes)\n",
                            fn.getName(true), fnRva, fn.getBody().getNumAddresses()));

                    // Callers
                    Set<String> callers = new LinkedHashSet<>();
                    ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(fn.getEntryPoint());
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        Function caller = getFunctionContaining(ref.getFromAddress());
                        if (caller != null) {
                            long cRva = caller.getEntryPoint().getOffset() - imageBase;
                            callers.add(String.format("%s (0x%X)", caller.getName(true), cRva));
                        }
                    }
                    if (!callers.isEmpty()) {
                        sb.append("// Callers (").append(callers.size()).append("): ");
                        int shown = 0;
                        for (String c : callers) {
                            if (shown++ > 0) sb.append(", ");
                            if (shown > 20) { sb.append("..."); break; }
                            sb.append(c);
                        }
                        sb.append("\n");
                    }
                    sb.append("\n");

                    DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        sb.append(res.getDecompiledFunction().getC());
                    } else {
                        sb.append("// Decompilation failed: ")
                          .append(res != null ? res.getErrorMessage() : "unknown")
                          .append("\n");
                    }
                }

                File outFile = new File(outDir, String.format("0x%X.c", rva));
                try (OutputStreamWriter w = new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8)) {
                    w.write(sb.toString());
                }
            }
        } finally {
            decomp.dispose();
        }
    }
}
