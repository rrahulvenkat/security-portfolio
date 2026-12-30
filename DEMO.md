# Demo script

About five minutes. Open the page, press **Start demo**, and move on with → or a clicker.

| Key | Does |
|---|---|
| → ← or a clicker | Next or previous step |
| Space | Pauses or resumes a replay. Next step if none is running |
| R, S | Restarts a replay, or skips to its end |
| Esc | Leaves the demo |

**Before you start:** save the page as a file (`index.html` from a build, or your browser's "Save page"). It works without a connection; only the source links need one. Choose dark or light to suit the room.

## What to say

**1. The problem (30 seconds).** "Attackers leave traces in logs, but there are far too many to read. And companies now give AI agents access to their systems, which can be tricked. I built five projects that work on both problems. Everything you'll see is measured, and every number links to its source."

**2. An attack gets caught (60 seconds).** Let the replay run. When the alert appears: "This is a real server's log. Someone is guessing passwords. The system raises the alert on the fifth try. The attacker makes 281 more, so a team would have had ten minutes to act."

**3. An AI agent gets stopped (60 seconds).** "This is a real AI, handling a made-up support ticket. An instruction is hidden in the ticket, and the AI follows it. It asks for a confidential payroll ticket. The answer is no, because its task never included that ticket. We don't rely on the AI to notice the trick."

**4. When AI is worth paying for (45 seconds).** "I gave the same log to simple rules and to an AI. Both got everything right, but the rules took a hundredth of a second and cost nothing. Without checks on its answers, the AI missed a quarter of the attempts, and only 44% of what it flagged was right. So: rules first, and AI only where rules can't do the job."

**5. What is covered (30 seconds).** "These are the stages of an attack, from the list the industry uses. Dark means caught in real data. Light means built, but not yet proven. The stages with nothing are listed too." Click a technique if someone asks about it.

**6. What it can't do yet (45 seconds).** "It finds one in three cases of malware calling home. My attacks on the AI assistant were too weak to show which defences work. And this is a prototype. Next is an AI analyst that investigates alerts, inside the limits you just saw."

## Questions you may get

**Is this live?** No, it's a recording: a real log, sent through the real system. A live demo would need made-up attacks. I can run the system itself on my laptop afterwards.

**Did it really take eight seconds?** That is the time in the log between the first try and the fifth. The system's own delay hasn't been measured.

**Does it stop the attack?** No. It raises an alert, and people decide what to do. AgentGuard is different: it does block an AI agent's action.

**Zero false alarms. Really?** On this log, yes: 2,000 lines from one server. That's too little to promise the same elsewhere.

**How is this different from a commercial product?** Those cover far more. This shows how such a system works, with its results open to check, and adds limits for AI agents.

**What would it need for real use?** More than one machine, sign-in and access control, more kinds of logs, and a trial with a security team.

**Was AI used to build it?** Answer this one in your own words. The commit history names Claude as co-author.
