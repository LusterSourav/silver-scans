
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;

public class FindVulns extends GhidraScript {
    public void run() throws Exception {
        String outputFile = getScriptArgs()[0];
        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        
        writer.println("=== VULNERABILITY ANALYSIS ===");
        
        // Dangerous functions
        String[] dangerousFuncs = {
            "strcpy", "strcat", "sprintf", "vsprintf", "gets",
            "scanf", "fscanf", "sscanf", "vfscanf", "vscanf", "vsscanf",
            "memcpy", "memmove", "strncpy", "strncat", "snprintf",
            "malloc", "calloc", "realloc", "free",
            "system", "popen", "exec", "execl", "execle", "execlp", "execv", "execve", "execvp",
            "setuid", "setgid", "seteuid", "setegid"
        };
        
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);
        
        int vulnCount = 0;
        while (funcs.hasNext()) {
            Function f = funcs.next();
            String funcName = f.getName().toLowerCase();
            
            for (String dangerous : dangerousFuncs) {
                if (funcName.contains(dangerous.toLowerCase())) {
                    writer.println("DANGEROUS FUNC: " + f.getName() + " @ " + f.getEntryPoint());
                    vulnCount++;
                    break;
                }
            }
            
            // Check for format string vulnerabilities
            PcodeOp[] ops = f.getPcodeOps();
            for (PcodeOp op : ops) {
                if (op.getMnemonic() == PcodeOp.CALL) {
                    Varnode target = op.getInput(0);
                    if (target != null && target.isAddress()) {
                        Function calledFunc = getFunctionAt(target.getAddress());
                        if (calledFunc != null) {
                            String calledName = calledFunc.getName().toLowerCase();
                            if (calledName.contains("printf") || calledName.contains("sprintf") 
                                || calledName.contains("fprintf") || calledName.contains("snprintf")) {
                                // Check if format string is user-controlled
                                Varnode formatArg = op.getInput(1);
                                if (formatArg != null && !formatArg.isConstant()) {
                                    writer.println("FORMAT STRING VULN: " + f.getName() + " calls " + calledFunc.getName() + " @ " + f.getEntryPoint());
                                    vulnCount++;
                                }
                            }
                        }
                    }
                }
            }
            
            writer.println("Total potential vulnerabilities: " + vulnCount);
            writer.close();
        }
    }
}
