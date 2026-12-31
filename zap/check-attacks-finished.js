// ZAP stops an attack at its time limit without a word. The rules that it didn't get to would then
// look like rules that found nothing, so this fails the plan.
const attacks = control.getExtensionLoader().getExtension("ExtensionActiveScan").getAllScans();

for (const attack of attacks) {
  for (const host of attack.getHostProcesses()) {
    const left = host.getPending().size();
    if (left > 0) {
      throw new Error(`"${attack.getDisplayName()}" was stopped with ${left} attack rules left`);
    }
  }
}
print(`All ${attacks.size()} attacks finished`);
