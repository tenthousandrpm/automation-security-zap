// ZAP doesn't scan the traffic of a login, but the quick scan's login also visits the Frontend's
// pages that need one. This records that traffic again as a user's, which ZAP does scan.
const HistoryReference = Java.type("org.parosproxy.paros.model.HistoryReference");

const session = model.getSession();
const ids = model
  .getDb()
  .getTableHistory()
  .getHistoryIdsOfHistType(session.getSessionId(), HistoryReference.TYPE_AUTHENTICATION);

let recorded = 0;
for (const id of ids) {
  const message = new HistoryReference(id).getHttpMessage();
  // The browser cancels some requests, which then have no response.
  if (message.getResponseHeader().getStatusCode() > 0) {
    new HistoryReference(session, HistoryReference.TYPE_ZAP_USER, message);
    recorded++;
  }
}
print(`Recorded ${recorded} messages of the logins again`);
