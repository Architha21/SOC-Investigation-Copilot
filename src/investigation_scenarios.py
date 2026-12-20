
INVESTIGATION_SCENARIOS = [

    {
        "scenario_id": "AUTH-01",
        "name": "Multiple Failed Logins Followed by Success",
        "category": "Authentication",

        "trigger_events": [
            "AUTH_FAILED",
            "AUTH_SUCCESS"
        ],

        "initial_assessment": "Suspicious",

        "investigation_questions": [
            "Is the source IP known or unusual?",
            "Was MFA successfully completed?",
            "Is the login location unusual?",
            "Was the device previously used by this user?",
            "Were there any suspicious activities after login?"
        ],

        "missing_evidence": [
            "MFA authentication details",
            "User login history",
            "Source IP reputation",
            "Device information"
        ],

        "recommended_actions": [
            "Review authentication logs",
            "Check MFA results",
            "Compare recent login locations",
            "Review subsequent user activity"
        ],

        "escalation_guidance": (
            "Escalate to L2 if suspicious login activity "
            "or additional compromise indicators are found."
        ),

        "possible_outcomes": [
            "Likely Benign",
            "Suspicious",
            "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },


    {
        "scenario_id": "AUTH-02",
        "name": "Repeated Failed Login Attempts",
        "category": "Authentication",
        "trigger_events": ["AUTH_FAILED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "How many failed attempts occurred?",
            "Did attempts target one or multiple accounts?",
            "Is the source IP known?",
            "Were attempts observed across multiple hosts?"
        ],
        "missing_evidence": [
            "Authentication history",
            "Source IP reputation",
            "Account lockout status"
        ],
        "recommended_actions": [
            "Check failed login frequency",
            "Identify targeted accounts",
            "Review source IP and geolocation",
            "Check for successful logins afterward"
        ],
        "escalation_guidance": "Escalate if attempts indicate password spraying or brute-force activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "AUTH-03",
        "name": "Login from an Unusual Location",
        "category": "Authentication",
        "trigger_events": ["AUTH_SUCCESS"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is this location unusual for the user?",
            "Is the source IP associated with a VPN or proxy?",
            "Was MFA completed?",
            "Is the device recognized?"
        ],
        "missing_evidence": [
            "Historical login locations",
            "Source IP details",
            "MFA results",
            "Device information"
        ],
        "recommended_actions": [
            "Compare login history",
            "Check IP reputation",
            "Review MFA activity",
            "Verify the login with the user if necessary"
        ],
        "escalation_guidance": "Escalate if the login is unexplained and supported by other compromise indicators.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "AUTH-04",
        "name": "Multiple MFA Push Requests",
        "category": "Authentication",
        "trigger_events": ["MFA_REQUEST"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "How many MFA requests were generated?",
            "Did the user approve an unexpected request?",
            "Were requests generated from an unusual IP?",
            "Did a successful login follow?"
        ],
        "missing_evidence": [
            "MFA request history",
            "MFA approval or denial status",
            "Authentication source details"
        ],
        "recommended_actions": [
            "Review MFA request history",
            "Confirm approval with the user",
            "Check successful authentication events",
            "Review account activity afterward"
        ],
        "escalation_guidance": "Escalate if an unexpected MFA request was approved or account misuse is suspected.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "AUTH-05",
        "name": "Login After Password Reset",
        "category": "Authentication",
        "trigger_events": ["PASSWORD_RESET", "AUTH_SUCCESS"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Who initiated the password reset?",
            "Was the reset requested by the user?",
            "Was MFA verified during the reset?",
            "Were there unusual activities after the reset?"
        ],
        "missing_evidence": [
            "Password reset audit logs",
            "Identity verification details",
            "MFA history",
            "Post-reset activity"
        ],
        "recommended_actions": [
            "Review password reset audit logs",
            "Validate the reset request",
            "Inspect subsequent sign-in activity",
            "Check for suspicious account changes"
        ],
        "escalation_guidance": "Escalate if the reset was unauthorized or followed by suspicious account activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "AUTH-06",
        "name": "Authentication from Multiple Devices",
        "category": "Authentication",
        "trigger_events": ["AUTH_SUCCESS"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Are the devices recognized by the user?",
            "Did the sessions overlap?",
            "Are the device fingerprints different?",
            "Did the sessions originate from unusual locations?"
        ],
        "missing_evidence": [
            "Device registration details",
            "Session history",
            "Login timestamps",
            "Source IP information"
        ],
        "recommended_actions": [
            "Review active sessions",
            "Compare device details",
            "Check login locations and timestamps",
            "Validate activity with the user if necessary"
        ],
        "escalation_guidance": "Escalate if concurrent sessions or unrecognized devices indicate possible account compromise.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },


    {
        "scenario_id": "END-01",
        "name": "Suspicious PowerShell Execution",
        "category": "Endpoint",
        "trigger_events": ["POWERSHELL_EXEC"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "What is the complete PowerShell command line?",
            "What is the parent process?",
            "Was encoded or obfuscated content used?",
            "Did PowerShell establish network connections?",
            "Was a file downloaded or executed?"
        ],
        "missing_evidence": [
            "Full command line",
            "Parent process details",
            "Process execution history",
            "Network connection details"
        ],
        "recommended_actions": [
            "Review the complete command line",
            "Inspect the process tree",
            "Check script and file activity",
            "Correlate network events",
            "Review EDR detection results"
        ],
        "escalation_guidance": "Escalate if suspicious commands, unauthorized downloads or additional malicious indicators are identified.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "END-02",
        "name": "Office Application Spawning PowerShell",
        "category": "Endpoint",
        "trigger_events": ["PROCESS_CREATE", "POWERSHELL_EXEC"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Did Word, Excel or another Office process launch PowerShell?",
            "Was a document recently opened?",
            "Was a macro or script involved?",
            "Did the child process contact an external IP?"
        ],
        "missing_evidence": [
            "Parent process name",
            "Document origin",
            "Command line",
            "Network telemetry"
        ],
        "recommended_actions": [
            "Inspect the parent-child process relationship",
            "Review recently opened documents",
            "Check macro and script activity",
            "Correlate endpoint and network events"
        ],
        "escalation_guidance": "Escalate if an Office process launched an unexpected script or suspicious network activity followed.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "END-03",
        "name": "Suspicious Script Execution",
        "category": "Endpoint",
        "trigger_events": ["SCRIPT_EXEC"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "What type of script was executed?",
            "Where was the script stored?",
            "Who executed it?",
            "Was the script downloaded?",
            "Did it modify system files or settings?"
        ],
        "missing_evidence": [
            "Script contents",
            "Script hash",
            "Execution context",
            "File origin"
        ],
        "recommended_actions": [
            "Review script contents",
            "Check file hash and reputation",
            "Inspect execution history",
            "Review related file and process activity"
        ],
        "escalation_guidance": "Escalate if the script performs unauthorized system changes or suspicious actions.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "END-04",
        "name": "Unusual Parent-Child Process Relationship",
        "category": "Endpoint",
        "trigger_events": ["PROCESS_CREATE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which process launched the child process?",
            "Is this parent-child relationship expected?",
            "What command line was used?",
            "Did the child process access sensitive resources?"
        ],
        "missing_evidence": [
            "Parent process path",
            "Child process path",
            "Command line",
            "Process execution history"
        ],
        "recommended_actions": [
            "Inspect the process tree",
            "Compare the relationship with normal system behavior",
            "Review executable signatures and hashes",
            "Correlate related endpoint events"
        ],
        "escalation_guidance": "Escalate if an unusual process relationship is supported by suspicious execution or system activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "END-05",
        "name": "Suspicious Scheduled Task Creation",
        "category": "Endpoint",
        "trigger_events": ["SCHEDULED_TASK_CREATE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which user created the scheduled task?",
            "What command does the task execute?",
            "Is the task scheduled to run repeatedly?",
            "Was the task created by an authorized administrator?"
        ],
        "missing_evidence": [
            "Task configuration",
            "Task execution command",
            "Creator account",
            "Task execution history"
        ],
        "recommended_actions": [
            "Review scheduled task configuration",
            "Identify the task creator",
            "Inspect the executable or script",
            "Check task execution history"
        ],
        "escalation_guidance": "Escalate if the task provides unauthorized persistence or executes suspicious commands.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "END-06",
        "name": "Executable Launched from Temporary Folder",
        "category": "Endpoint",
        "trigger_events": ["PROCESS_CREATE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "What executable was launched?",
            "Was it launched from a temporary directory?",
            "Is the file digitally signed?",
            "What is the file hash reputation?",
            "What process launched the executable?"
        ],
        "missing_evidence": [
            "Executable path",
            "File hash",
            "Digital signature",
            "Parent process"
        ],
        "recommended_actions": [
            "Review executable path and origin",
            "Check file hash reputation",
            "Inspect digital signature",
            "Review parent-child process activity",
            "Check EDR detection history"
        ],
        "escalation_guidance": "Escalate if the executable is untrusted and associated with suspicious behavior.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]

    },

    {
        "scenario_id": "NET-01",
        "name": "Connection to Suspicious External IP",
        "category": "Network",
        "trigger_events": ["NETWORK_CONNECTION"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is the destination IP known or newly observed?",
            "Is the IP associated with malicious activity?",
            "Which process initiated the connection?",
            "Is this connection expected for the host?"
        ],
        "missing_evidence": [
            "Destination IP reputation",
            "Process ownership",
            "Firewall and proxy logs",
            "Historical connection records"
        ],
        "recommended_actions": [
            "Check destination IP reputation",
            "Identify the process responsible",
            "Review firewall and proxy logs",
            "Compare with historical network activity"
        ],
        "escalation_guidance": "Escalate if the destination is confirmed malicious or associated with other suspicious behavior.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "NET-02",
        "name": "Unusual Outbound Network Traffic",
        "category": "Network",
        "trigger_events": ["NETWORK_CONNECTION"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is outbound traffic higher than the host baseline?",
            "Which application generated the traffic?",
            "What is the destination?",
            "Did the traffic occur during unusual hours?"
        ],
        "missing_evidence": [
            "Network traffic volume",
            "Host baseline",
            "Application details",
            "Connection history"
        ],
        "recommended_actions": [
            "Review outbound traffic volume",
            "Identify the responsible application",
            "Compare traffic with historical behavior",
            "Inspect destination details"
        ],
        "escalation_guidance": "Escalate if unusual outbound activity is unexplained or linked to suspicious processes.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "NET-03",
        "name": "Repeated DNS Requests to Suspicious Domain",
        "category": "Network",
        "trigger_events": ["DNS_QUERY"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is the queried domain newly observed?",
            "Does the domain have a suspicious reputation?",
            "Which host and process generated the requests?",
            "Are requests repeated at regular intervals?"
        ],
        "missing_evidence": [
            "DNS query history",
            "Domain reputation",
            "Process ownership",
            "DNS response details"
        ],
        "recommended_actions": [
            "Review DNS query frequency",
            "Check domain reputation",
            "Identify the originating host and process",
            "Correlate DNS and network connections"
        ],
        "escalation_guidance": "Escalate if the domain is malicious or repeated requests are linked to suspicious endpoint behavior.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "NET-04",
        "name": "Connection to Unusual Network Port",
        "category": "Network",
        "trigger_events": ["NETWORK_CONNECTION"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which destination port was contacted?",
            "Is the port expected for this application?",
            "Is the connection inbound or outbound?",
            "Which process initiated the connection?"
        ],
        "missing_evidence": [
            "Destination port",
            "Network direction",
            "Application details",
            "Firewall logs"
        ],
        "recommended_actions": [
            "Review source and destination ports",
            "Validate expected application behavior",
            "Inspect firewall records",
            "Identify the process initiating the connection"
        ],
        "escalation_guidance": "Escalate if the port is used by an unauthorized service or suspicious process.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "NET-05",
        "name": "Possible Command and Control Communication",
        "category": "Network",
        "trigger_events": ["NETWORK_CONNECTION", "DNS_QUERY"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Are connections made at regular intervals?",
            "Is the destination associated with known malicious infrastructure?",
            "Which process generated the communication?",
            "Are multiple endpoints contacting the same destination?"
        ],
        "missing_evidence": [
            "Connection timestamps",
            "Destination reputation",
            "DNS history",
            "Process execution details"
        ],
        "recommended_actions": [
            "Analyze connection frequency and timing",
            "Review destination IP and domain reputation",
            "Identify the responsible process",
            "Check whether other endpoints show similar activity"
        ],
        "escalation_guidance": "Escalate if communication is supported by threat intelligence or additional compromise indicators.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]

    },

    {
        "scenario_id": "MAL-01",
        "name": "EDR Detects and Blocks Suspicious File",
        "category": "Malware and EDR",
        "trigger_events": ["EDR_BLOCK"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Was the file blocked or quarantined successfully?",
            "Was execution prevented?",
            "What is the file hash?",
            "Were related processes observed?",
            "Did the same file appear on other endpoints?"
        ],
        "missing_evidence": [
            "File hash",
            "EDR action status",
            "Process execution history",
            "Other endpoint detections"
        ],
        "recommended_actions": [
            "Validate the EDR block action",
            "Review file hash reputation",
            "Check whether execution occurred",
            "Review related process activity",
            "Search for the same hash across endpoints"
        ],
        "escalation_guidance": "Escalate if execution occurred, the file remains active, or related compromise indicators are found.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "MAL-02",
        "name": "Suspected Malware Execution",
        "category": "Malware and EDR",
        "trigger_events": ["PROCESS_CREATE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "What executable was launched?",
            "Is the file trusted or digitally signed?",
            "What is its hash reputation?",
            "Did the process create child processes?",
            "Did it modify files or system settings?"
        ],
        "missing_evidence": [
            "File hash",
            "Digital signature",
            "Process tree",
            "File modification history"
        ],
        "recommended_actions": [
            "Inspect executable metadata",
            "Check file hash reputation",
            "Review process tree",
            "Inspect file and registry activity",
            "Correlate related EDR detections"
        ],
        "escalation_guidance": "Escalate if the executable is confirmed malicious or exhibits suspicious behavior supported by evidence.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "MAL-03",
        "name": "Suspicious File Download",
        "category": "Malware and EDR",
        "trigger_events": ["FILE_DOWNLOAD"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which process downloaded the file?",
            "What is the source URL or domain?",
            "What is the file hash?",
            "Was the downloaded file executed?",
            "Did EDR detect or block it?"
        ],
        "missing_evidence": [
            "Download URL",
            "File hash",
            "Process details",
            "Execution status"
        ],
        "recommended_actions": [
            "Identify the downloading process",
            "Review the source URL and domain",
            "Check file hash reputation",
            "Verify whether execution occurred",
            "Review EDR response"
        ],
        "escalation_guidance": "Escalate if the file is malicious or execution is associated with suspicious activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "MAL-04",
        "name": "File Hash Matches Threat Intelligence",
        "category": "Malware and EDR",
        "trigger_events": ["FILE_DETECTED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is the hash an exact match?",
            "How reliable and recent is the threat intelligence source?",
            "Was the file executed?",
            "Which hosts contain the file?"
        ],
        "missing_evidence": [
            "File hash",
            "Threat intelligence source",
            "File execution status",
            "Endpoint scope"
        ],
        "recommended_actions": [
            "Validate the hash against trusted intelligence",
            "Review threat intelligence confidence and freshness",
            "Check file execution history",
            "Search for the hash across endpoints"
        ],
        "escalation_guidance": "Escalate if the match is reliable and the file is present or executed on an endpoint.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "MAL-05",
        "name": "Ransomware-Like File Activity",
        "category": "Malware and EDR",
        "trigger_events": ["FILE_MODIFICATION"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Were many files modified in a short period?",
            "Were files renamed or encrypted?",
            "Were ransom notes detected?",
            "Did the activity originate from one process?",
            "Are multiple endpoints affected?"
        ],
        "missing_evidence": [
            "File modification history",
            "Process ownership",
            "File rename patterns",
            "Endpoint scope"
        ],
        "recommended_actions": [
            "Review file modification patterns",
            "Identify the responsible process",
            "Check for ransom notes and encryption indicators",
            "Determine affected endpoints",
            "Follow incident response containment procedures if confirmed"
        ],
        "escalation_guidance": "Immediately escalate when ransomware behavior is strongly supported. Follow the organization's approved containment procedure.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious",
            "Potentially Malicious", "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "PHISH-01",
        "name": "Suspicious Email with Malicious Link",
        "category": "Phishing",
        "trigger_events": ["EMAIL_RECEIVED", "URL_CLICKED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Who sent the email?",
            "Does the sender domain match the claimed organization?",
            "Was the URL accessed by the recipient?",
            "Did the browser or endpoint detect suspicious activity?"
        ],
        "missing_evidence": [
            "Email headers",
            "URL reputation",
            "Browser activity",
            "Endpoint telemetry"
        ],
        "recommended_actions": [
            "Inspect the sender and email headers",
            "Analyze the URL using approved security tools",
            "Check whether the user entered credentials",
            "Review endpoint and browser activity"
        ],
        "escalation_guidance": "Escalate if the link leads to credential theft, malware delivery, or confirmed malicious activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PHISH-02",
        "name": "Email with Suspicious Attachment",
        "category": "Phishing",
        "trigger_events": ["EMAIL_ATTACHMENT", "FILE_OPENED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "What is the attachment type and file name?",
            "Did the recipient open or execute the attachment?",
            "Did it create child processes or network connections?",
            "Did EDR detect or block suspicious behavior?"
        ],
        "missing_evidence": [
            "Attachment hash",
            "File reputation",
            "Process execution details",
            "EDR investigation results"
        ],
        "recommended_actions": [
            "Collect the attachment hash",
            "Check file reputation using approved tools",
            "Review process creation and child processes",
            "Check EDR actions and endpoint activity"
        ],
        "escalation_guidance": "Escalate if the attachment executed suspicious code or caused malicious endpoint activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PHISH-03",
        "name": "Possible Credential Phishing",
        "category": "Phishing",
        "trigger_events": ["URL_CLICKED", "CREDENTIAL_SUBMITTED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Did the user enter corporate credentials?",
            "Was the destination page legitimate?",
            "Were there unusual logins after the interaction?",
            "Were MFA prompts or password resets observed?"
        ],
        "missing_evidence": [
            "Destination URL and domain reputation",
            "User confirmation",
            "Authentication logs",
            "MFA activity"
        ],
        "recommended_actions": [
            "Verify the destination domain",
            "Review authentication activity after the click",
            "Check for suspicious MFA requests",
            "Follow the organization's credential-compromise procedure if exposure is confirmed"
        ],
        "escalation_guidance": "Escalate immediately if corporate credentials may have been exposed or account misuse is observed.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PHISH-04",
        "name": "Email Spoofing or Impersonation",
        "category": "Phishing",
        "trigger_events": ["EMAIL_RECEIVED", "SENDER_SPOOF_DETECTED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Does the sender address impersonate a trusted person or organization?",
            "Do SPF, DKIM, and DMARC results indicate authentication failure?",
            "Does the message request money, credentials, or sensitive information?",
            "Were other recipients targeted?"
        ],
        "missing_evidence": [
            "Full email headers",
            "SPF, DKIM, and DMARC results",
            "Message content",
            "Recipient scope"
        ],
        "recommended_actions": [
            "Inspect the sender address and email headers",
            "Validate SPF, DKIM, and DMARC results",
            "Search for similar messages across recipients",
            "Report or quarantine the message according to organizational procedure"
        ],
        "escalation_guidance": "Escalate if impersonation is confirmed or multiple users are targeted.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PHISH-05",
        "name": "Suspicious Email Forwarding Rule",
        "category": "Phishing",
        "trigger_events": ["MAILBOX_RULE_CREATED", "EMAIL_FORWARDING_ENABLED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Who created the forwarding rule?",
            "Was the rule created by the mailbox owner?",
            "Are emails being forwarded to an external address?",
            "Was the account accessed from an unusual location or device?"
        ],
        "missing_evidence": [
            "Mailbox audit logs",
            "Rule creation details",
            "Forwarding destination",
            "Recent authentication activity"
        ],
        "recommended_actions": [
            "Review mailbox audit logs",
            "Inspect the rule conditions and forwarding destination",
            "Correlate rule creation with authentication activity",
            "Validate the activity with the mailbox owner"
        ],
        "escalation_guidance": "Escalate if unauthorized forwarding or suspected mailbox compromise is identified.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },

    {
        "scenario_id": "PRIV-01",
        "name": "Unusual Privilege Assignment",
        "category": "Privilege Escalation",
        "trigger_events": ["PRIVILEGE_ASSIGNED"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Who assigned the elevated privilege?",
            "Was the change approved?",
            "Which account received the privilege?",
            "Was the activity performed during an expected change window?"
        ],
        "missing_evidence": [
            "Identity audit logs",
            "Change approval records",
            "Account role history",
            "Administrator activity"
        ],
        "recommended_actions": [
            "Review the privilege assignment audit event",
            "Validate the change with the responsible administrator",
            "Check recent activity by the affected account",
            "Review whether the privilege is still required"
        ],
        "escalation_guidance": "Escalate if an unauthorized privilege assignment or suspicious administrator activity is identified.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PRIV-02",
        "name": "Suspicious Administrator Account Usage",
        "category": "Privilege Escalation",
        "trigger_events": ["ADMIN_LOGIN"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Is the administrator account normally used by this person?",
            "Was the login from a known device and location?",
            "Were privileged commands or administrative changes performed?",
            "Was MFA successfully completed?"
        ],
        "missing_evidence": [
            "Privileged account baseline",
            "Authentication logs",
            "MFA logs",
            "Administrative command history"
        ],
        "recommended_actions": [
            "Validate the administrator login against normal activity",
            "Review commands and actions performed after login",
            "Correlate authentication with endpoint telemetry",
            "Check for unauthorized configuration changes"
        ],
        "escalation_guidance": "Escalate if the administrator account appears compromised or performs unauthorized actions.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PRIV-03",
        "name": "Suspicious Service or Account Permission Change",
        "category": "Privilege Escalation",
        "trigger_events": ["PERMISSION_CHANGE", "SERVICE_CONFIG_CHANGE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which account or service was modified?",
            "What permissions or configuration values changed?",
            "Was the change authorized?",
            "Did the change allow execution with elevated privileges?"
        ],
        "missing_evidence": [
            "Before-and-after configuration",
            "Change management records",
            "Process execution details",
            "Account ownership information"
        ],
        "recommended_actions": [
            "Compare the previous and current configuration",
            "Identify the account responsible for the change",
            "Review related process execution events",
            "Validate the change with the system owner"
        ],
        "escalation_guidance": "Escalate if the change enables unauthorized elevated execution or weakens security controls.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PRIV-04",
        "name": "Remote Login to Multiple Internal Hosts",
        "category": "Lateral Movement",
        "trigger_events": ["REMOTE_LOGIN"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Did the same account access multiple internal hosts?",
            "Are the destination systems normally accessed by this user?",
            "Were remote sessions initiated using approved administration tools?",
            "Did suspicious activity occur after the remote logins?"
        ],
        "missing_evidence": [
            "Remote authentication logs",
            "Source and destination host details",
            "User access baseline",
            "Process activity on destination hosts"
        ],
        "recommended_actions": [
            "Build a timeline of remote logins",
            "Identify all source and destination hosts",
            "Compare access with normal user behavior",
            "Correlate remote logins with process and network events"
        ],
        "escalation_guidance": "Escalate if unauthorized access across multiple hosts or suspicious remote execution is observed.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "PRIV-05",
        "name": "Possible Pass-the-Hash or Credential Reuse Activity",
        "category": "Lateral Movement",
        "trigger_events": ["SUSPICIOUS_AUTH_PATTERN", "REMOTE_LOGIN"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Are the same credentials being used across multiple hosts?",
            "Were unusual authentication protocols or logon types observed?",
            "Did authentication originate from an unusual endpoint?",
            "Are there signs of credential dumping or theft?"
        ],
        "missing_evidence": [
            "Detailed authentication events",
            "Logon type and authentication protocol",
            "Endpoint security telemetry",
            "Credential access indicators"
        ],
        "recommended_actions": [
            "Correlate authentication activity across affected hosts",
            "Review logon types and authentication protocols",
            "Inspect endpoint telemetry for credential access behavior",
            "Check whether the account has legitimate access to the hosts"
        ],
        "escalation_guidance": "Escalate if credential theft indicators or unauthorized lateral movement are supported by evidence.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },


    {
        "scenario_id": "CLOUD-01",
        "name": "Suspicious Cloud Console Login",
        "category": "Cloud Security",
        "trigger_events": ["CLOUD_LOGIN"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Was the login from an unusual IP, location, or device?",
            "Was MFA successfully completed?",
            "Is the account expected to access the cloud console?",
            "What actions were performed after login?"
        ],
        "missing_evidence": [
            "Cloud identity audit logs",
            "MFA authentication details",
            "User login baseline",
            "Cloud activity logs"
        ],
        "recommended_actions": [
            "Review cloud authentication logs",
            "Validate the login with the account owner",
            "Inspect actions performed during the session",
            "Correlate the login with endpoint and network activity"
        ],
        "escalation_guidance": "Escalate if the login is unauthorized or followed by suspicious cloud resource activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "CLOUD-02",
        "name": "Unauthorized Cloud Configuration Change",
        "category": "Cloud Security",
        "trigger_events": ["CLOUD_CONFIG_CHANGE"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which cloud resource or configuration was modified?",
            "Who performed the change?",
            "Was the change approved?",
            "Did the change expose a resource or weaken a security control?"
        ],
        "missing_evidence": [
            "Cloud audit logs",
            "Previous configuration",
            "Change approval records",
            "Resource exposure details"
        ],
        "recommended_actions": [
            "Inspect the configuration change details",
            "Identify the responsible identity",
            "Compare the previous and current configurations",
            "Assess the impact on cloud resource security"
        ],
        "escalation_guidance": "Escalate if an unauthorized change exposes sensitive resources or disables security controls.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "CLOUD-03",
        "name": "Suspicious Cloud Access Key Usage",
        "category": "Cloud Security",
        "trigger_events": ["CLOUD_API_AUTH"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which identity or access key was used?",
            "Is the source IP or location expected?",
            "Was the key recently created or rotated?",
            "What API operations were performed?"
        ],
        "missing_evidence": [
            "API authentication logs",
            "Access key ownership and age",
            "Source IP reputation and history",
            "API activity details"
        ],
        "recommended_actions": [
            "Identify the owner of the access key",
            "Review API calls made using the key",
            "Compare usage with the normal baseline",
            "Follow the approved key rotation or revocation procedure if compromise is suspected"
        ],
        "escalation_guidance": "Escalate if the key is used by an unauthorized identity or performs suspicious API operations.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "CLOUD-04",
        "name": "Unusual Cloud Resource Activity",
        "category": "Cloud Security",
        "trigger_events": ["CLOUD_RESOURCE_ACTIVITY"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which cloud resources were accessed or created?",
            "Was the activity expected for this identity?",
            "Did the activity involve unusual data access or resource exposure?",
            "Were multiple resources accessed in a short period?"
        ],
        "missing_evidence": [
            "Cloud resource audit logs",
            "Identity and access details",
            "Resource ownership and sensitivity",
            "Historical activity baseline"
        ],
        "recommended_actions": [
            "Identify the resources involved",
            "Review the identity and permissions used",
            "Compare the activity with historical behavior",
            "Check for related data access or configuration changes"
        ],
        "escalation_guidance": "Escalate if the activity indicates unauthorized resource access, exposure, or possible data theft.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },


    {
        "scenario_id": "EXFIL-01",
        "name": "Unusual Large Data Transfer",
        "category": "Data Exfiltration",
        "trigger_events": ["LARGE_DATA_TRANSFER"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "How much data was transferred?",
            "Was the destination internal or external?",
            "Is this transfer normal for the user or host?",
            "Was the transfer approved?"
        ],
        "missing_evidence": [
            "Network flow records",
            "Data volume and transfer duration",
            "Destination ownership and reputation",
            "User activity baseline"
        ],
        "recommended_actions": [
            "Review the transfer volume and timeline",
            "Identify the source and destination",
            "Compare the activity with normal user behavior",
            "Validate the transfer with the data owner"
        ],
        "escalation_guidance": "Escalate if sensitive data was transferred to an unauthorized destination.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "EXFIL-02",
        "name": "Unusual Upload to External Storage",
        "category": "Data Exfiltration",
        "trigger_events": ["EXTERNAL_UPLOAD"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which external storage service was accessed?",
            "What files or data were uploaded?",
            "Was the service approved by the organization?",
            "Did the user normally access this service?"
        ],
        "missing_evidence": [
            "Proxy or CASB logs",
            "File names and classifications",
            "Upload destination details",
            "User activity history"
        ],
        "recommended_actions": [
            "Identify the external storage destination",
            "Review uploaded file metadata and sensitivity",
            "Check whether the service is organization-approved",
            "Correlate upload activity with endpoint and browser logs"
        ],
        "escalation_guidance": "Escalate if confidential or sensitive data was uploaded to an unauthorized service.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "EXFIL-03",
        "name": "Unusual Access to Sensitive Files",
        "category": "Data Exfiltration",
        "trigger_events": ["SENSITIVE_FILE_ACCESS"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which sensitive files were accessed?",
            "Does the user have a business need to access them?",
            "Was there an unusual number of file access events?",
            "Were files copied, downloaded, or transferred afterward?"
        ],
        "missing_evidence": [
            "File access audit logs",
            "Data classification information",
            "User permissions and business role",
            "File copy or transfer telemetry"
        ],
        "recommended_actions": [
            "Identify the files and their sensitivity",
            "Validate access permissions and business justification",
            "Build a timeline of file access activity",
            "Check for subsequent copying or transfer events"
        ],
        "escalation_guidance": "Escalate if access is unauthorized or followed by suspicious copying or transfer activity.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    },
    {
        "scenario_id": "EXFIL-04",
        "name": "Possible Data Exfiltration Through Removable Media",
        "category": "Data Exfiltration",
        "trigger_events": ["USB_DEVICE_CONNECTED", "FILE_COPIED_TO_REMOVABLE_MEDIA"],
        "initial_assessment": "Suspicious",
        "investigation_questions": [
            "Which removable device was connected?",
            "Which files were copied to the device?",
            "Was the device authorized?",
            "Was the activity consistent with the user's job responsibilities?"
        ],
        "missing_evidence": [
            "USB device connection logs",
            "File copy audit events",
            "Device authorization records",
            "File classification and sensitivity"
        ],
        "recommended_actions": [
            "Identify the connected device and its owner",
            "Review files copied to removable media",
            "Validate device authorization",
            "Correlate file copy activity with user and endpoint history"
        ],
        "escalation_guidance": "Escalate if sensitive information was copied to an unauthorized removable device.",
        "possible_outcomes": [
            "Likely Benign", "Suspicious", "Potentially Malicious",
            "Insufficient Evidence"
        ]
    }

]







