
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;

public class ExtractInfo extends GhidraScript {
    public void run() throws Exception {
        String outputFile = getScriptArgs()[0];
        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        
        writer.println("=== PROGRAM INFO ===");
        writer.println("Name: " + currentProgram.getName());
        writer.println("Language: " + currentProgram.getLanguage().toString());
        writer.println("Compiler: " + currentProgram.getCompilerSpec().getCompilerName());
        
        writer.println("\n=== MEMORY BLOCKS ===");
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (MemoryBlock block : blocks) {
            writer.println("Block: " + block.getName() + " " + block.getStart() + "-" + block.getEnd() 
                + " RWX=" + block.isRead() + "/" + block.isWrite() + "/" + block.isExecute());
        }
        
        writer.println("\n=== FUNCTIONS ===");
        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);
        int funcCount = 0;
        while (funcs.hasNext()) {
            Function f = funcs.next();
            writer.println("Func: " + f.getName() + " @ " + f.getEntryPoint() 
                + " Stack: " + f.getStackFrame().getFrameSize() 
                + " Thunk: " + f.isThunk());
            funcCount++;
        }
        writer.println("Total functions: " + funcCount);
        
        writer.println("\n=== EXPORTS ===");
        SymbolTable st = currentProgram.getSymbolTable();
        SymbolIterator exports = st.getExternalSymbols();
        while (exports.hasNext()) {
            Symbol s = exports.next();
            writer.println("Export: " + s.getName() + " @ " + s.getAddress());
        }
        
        writer.println("\n=== IMPORTS ===");
        SymbolIterator imports = st.getExternalSymbols();
        while (imports.hasNext()) {
            Symbol s = imports.next();
            if (s.isExternal()) {
                writer.println("Import: " + s.getName() + " @ " + s.getAddress());
            }
        }
        
        writer.println("\n=== STRINGS ===");
        StringManager sm = currentProgram.getStringManager();
        int stringCount = 0;
        for (StringInstance si : sm.getAllStrings(true)) {
            if (stringCount < 100) {
                writer.println("String @ " + si.getAddress() + ": " + si.getString());
            }
            stringCount++;
        }
        writer.println("Total strings: " + stringCount);
        
        writer.println("\n=== MEMORY REFERENCES ===");
        ReferenceManager rm = currentProgram.getReferenceManager();
        ReferenceIterator refs = rm.getReferencesTo(currentProgram.getMinAddress());
        int refCount = 0;
        while (refs.hasNext() && refCount < 100) {
            Reference r = refs.next();
            writer.println("Ref: " + r.getFromAddress() + " -> " + r.getToAddress() + " Type: " + r.getReferenceType());
            refCount++;
        }
        
        writer.close();
    }
}
