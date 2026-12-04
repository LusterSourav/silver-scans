
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;

public class FindCrypto extends GhidraScript {
    public void run() throws Exception {
        String outputFile = getScriptArgs()[0];
        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        
        writer.println("=== CRYPTOGRAPHIC OPERATIONS ===");
        
        // Known crypto constants
        String[] cryptoConstants = {
            "MD5", "SHA1", "SHA256", "SHA512", "SHA3",
            "AES", "DES", "3DES", "RC4", "RC2", "Blowfish", "Twofish",
            "RSA", "DSA", "ECDSA", "DiffieHellman", "ECDH",
            "PBKDF2", "bcrypt", "scrypt", "argon2",
            "HMAC", "CMAC", "GCM", "CCM", "CTR", "CBC", "ECB"
        };
        
        Listing listing = currentProgram.getListing();
        InstructionIterator instructions = listing.getInstructions(true);
        
        int found = 0;
        while (instructions.hasNext()) {
            Instruction instr = instructions.next();
            String mnemonic = instr.getMnemonicString();
            
            // Look for crypto-related calls
            if (mnemonic.equals("CALL")) {
                Address target = instr.getFlowTargets()[0];
                Function func = getFunctionAt(target);
                if (func != null) {
                    String funcName = func.getName().toUpperCase();
                    for (String crypto : cryptoConstants) {
                        if (funcName.contains(crypto)) {
                            writer.println("CRYPTO CALL: " + func.getName() + " @ " + instr.getAddress());
                            found++;
                            break;
                        }
                    }
                }
            }
            
            // Check for crypto constants in memory
            writer.println("\n=== CRYPTO CONSTANTS IN MEMORY ===");
            MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
            for (MemoryBlock block : blocks) {
                if (block.isRead()) {
                    byte[] bytes = new byte[(int) block.getSize()];
                    block.getBytes(block.getStart(), bytes);
                    String data = new String(bytes);
                    for (String crypto : cryptoConstants) {
                        int index = data.indexOf(crypto);
                        if (index >= 0) {
                            Address addr = block.getStart().add(index);
                            writer.println("Found " + crypto + " at " + addr);
                            found++;
                        }
                    }
                }
            }
            
            writer.println("Total crypto references found: " + found);
            writer.close();
        }
    }
}
