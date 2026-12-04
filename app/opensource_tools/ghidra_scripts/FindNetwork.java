
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;

public class FindNetwork extends GhidraScript {
    public void run() throws Exception {
        String outputFile = getScriptArgs()[0];
        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        
        writer.println("=== NETWORK ANALYSIS ===");
        
        // Network-related functions
        String[] networkFuncs = {
            "socket", "connect", "bind", "listen", "accept", "send", "recv",
            "sendto", "recvfrom", "sendmsg", "recvmsg",
            "http", "https", "url", "uri", "httpclient", "okhttp",
            "retrofit", "volley", "websockets", "webview"
        };
        
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);
        
        int networkCount = 0;
        while (funcs.hasNext()) {
            Function f = funcs.next();
            String funcName = f.getName().toLowerCase();
            
            for (String netFunc : networkFuncs) {
                if (funcName.contains(netFunc.toLowerCase())) {
                    writer.println("NETWORK FUNC: " + f.getName() + " @ " + f.getEntryPoint());
                    networkCount++;
                    break;
                }
            }
        }
        
        writer.println("Total network functions: " + networkCount);
        writer.close();
    }
}
