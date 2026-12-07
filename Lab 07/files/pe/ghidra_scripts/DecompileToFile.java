// DFIR101 Lab 07: decompile the named functions of the current program and print the C code.
// Usage (headless): -postScript DecompileToFile.java main hmmm
// @category DFIR101
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileToFile extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        for (String name : getScriptArgs()) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!f.getName().equals(name)) {
                    continue;
                }
                DecompileResults r = ifc.decompileFunction(f, 60, monitor);
                println("===== " + currentProgram.getName() + " :: " + name + " @ " + f.getEntryPoint());
                println(r.getDecompiledFunction().getC());
            }
        }
        ifc.dispose();
    }
}
