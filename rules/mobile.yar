rule Pegasus_Spyware_Indicators {
    meta:
        description = "Pegasus spyware indicators"
        author = "Mobile Forensics Scanner"
        severity = "critical"
    strings:
        $pegasus1 = "com.pegasus" ascii wide
        $pegasus3 = "NSO Group" ascii wide
    condition:
        // The bare word "Pegasus" is dropped, benign libraries and apps use that name
        any of them
}

rule Predator_Spyware_Indicators {
    meta:
        description = "Predator spyware indicators"
        author = "Mobile Forensics Scanner"
        severity = "critical"
    strings:
        $predator2 = "Cytrox" ascii wide
    condition:
        // The bare word "Predator" is a common app and game name, so only the vendor name counts
        $predator2
}

rule Generic_Malware_Patterns {
    meta:
        description = "Generic mobile malware patterns"
        author = "Mobile Forensics Scanner"
        severity = "high"
    strings:
        $sms_intercept = "android.provider.Telephony.SMS_RECEIVED" ascii
        $device_admin = "android.app.admin.DeviceAdminReceiver" ascii
        $accessibility = "android.accessibilityservice.AccessibilityService" ascii
        $overlay = "SYSTEM_ALERT_WINDOW" ascii
        $root_check = "/system/xbin/su" ascii
        $frida = "frida" ascii wide
        $xposed = "Xposed" ascii wide
        $magisk = "magisk" ascii wide
    condition:
        3 of them
}

rule Suspicious_Network_Indicators {
    meta:
        description = "Suspicious network communication patterns"
        author = "Mobile Forensics Scanner"
        severity = "medium"
    strings:
        $tor = ".onion" ascii
        $c2_pattern1 = "command" ascii
        $c2_pattern2 = "control" ascii
        $c2_pattern3 = "beacon" ascii
        // Anchored on the scheme so YARA has a long atom, the old pattern started with a digit class
        $hardcoded_ip = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/ ascii
    condition:
        // "command" and "control" alone appear in nearly every app, and so do bare .onion strings in Tor aware
        // libraries, so a network indicator and a C2 word must occur together
        ($tor or $hardcoded_ip) and 1 of ($c2_pattern*)
}

rule Data_Exfiltration_Indicators {
    meta:
        description = "Data exfiltration capabilities"
        author = "Mobile Forensics Scanner"
        severity = "high"
    strings:
        $contacts = "ContactsContract" ascii
        $call_log = "CallLog" ascii
        $sms = "SmsMessage" ascii
        $location = "LocationManager" ascii
        $camera = "Camera.open" ascii
        $mic = "MediaRecorder" ascii
        $upload = "HttpURLConnection" ascii
        $ftp = "FTPClient" ascii
    condition:
        4 of them
}