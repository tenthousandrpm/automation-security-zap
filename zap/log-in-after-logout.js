// Logs in again after an attack that logged out. ZAP notices an ended login by the Backend's answer,
// but the logout endpoints then answer with a server error that says nothing about a login. Without
// this, only the first of their attacks would be logged in.
const HttpSender = Java.type("org.parosproxy.paros.network.HttpSender");

const context = model.getSession().getContext("Backend");
const [alice] = control
  .getExtensionLoader()
  .getExtension("ExtensionUserManagement")
  .getContextUserAuthManager(context.getId())
  .getUsers();

function sendingRequest(message, initiator, helper) {}

function responseReceived(message, initiator, helper) {
  if (
    initiator === HttpSender.ACTIVE_SCANNER_INITIATOR &&
    message.getRequestHeader().getURI().toString().includes("/auth/logout/") &&
    message.getResponseHeader().getStatusCode() === 200
  ) {
    alice.queueAuthentication(message);
  }
}
