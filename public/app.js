const { username, target } = window.CHAT_CONFIG;

const statusEl = document.getElementById("status");
const logEl = document.getElementById("log");
const messagesEl = document.getElementById("messages");
const messageInput = document.getElementById("messageInput");
const sendBtn = document.getElementById("sendBtn");
const securityStatusEl = document.getElementById("securityStatus");
const localFingerprintEl = document.getElementById("localFingerprint");
const remoteFingerprintEl = document.getElementById("remoteFingerprint");
const verifiedBadgeEl = document.getElementById("verifiedBadge");
const toggleDebugBtn = document.getElementById("toggleDebugBtn");
const debugPanel = document.getElementById("debugPanel");
const logContainer = document.getElementById("logContainer");

let ws;

let signKeyPair;
let dhKeyPair;
let remoteSignPublicKey;
let remoteDhPublicKey;
let sharedSecretKey;
let messageCounter = 0;
let seenCounters = new Set();
let localFingerprint = "";
let remoteFingerprint = "";
let debugVisible = false;

function log(message) {
  const time = new Date().toLocaleTimeString();
  logEl.textContent += `[${time}] ${message}\n`;
  logEl.scrollTop = logEl.scrollHeight;
}

function addMessage(text, type = "system", sender = "") {
  const div = document.createElement("div");
  div.className = `message ${type}`;

  const time = new Date().toLocaleTimeString();

  const avatar = document.createElement("div");
  avatar.className = "avatar";
  avatar.textContent = sender ? sender[0].toUpperCase() : "?";

  const content = document.createElement("div");
  content.className = "message-content";

  content.innerHTML = `
    <div class="message-header">
      <span class="message-sender">${sender}</span>
      <span class="message-time">${time}</span>
    </div>
    <div class="message-text">${text}</div>
  `;

  div.appendChild(avatar);
  div.appendChild(content);

  messagesEl.appendChild(div);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

function bufferToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function stringToArrayBuffer(str) {
  return new TextEncoder().encode(str);
}

function arrayBufferToString(buffer) {
  return new TextDecoder().decode(buffer);
}

function randomIv() {
  return crypto.getRandomValues(new Uint8Array(12));
}

async function computeJwkFingerprint(jwk) {
  const json = JSON.stringify(jwk);
  const digest = await crypto.subtle.digest("SHA-256", stringToArrayBuffer(json));
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return hex.slice(0, 32);
}

async function generateIdentityKeys() {
  log("Génération clé de signature...");

  signKeyPair = await crypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256"
    },
    true,
    ["sign", "verify"]
  );

  log("Clé signature générée");

  log("Génération clé échange ECDH...");

  dhKeyPair = await crypto.subtle.generateKey(
    {
      name: "ECDH",
      namedCurve: "P-256"
    },
    true,
    ["deriveKey"]
  );

  log("Clé échange générée");

  const signPublicKeyJwk = await crypto.subtle.exportKey("jwk", signKeyPair.publicKey);
  const dhPublicKeyJwk = await crypto.subtle.exportKey("jwk", dhKeyPair.publicKey);

  localFingerprint = await computeJwkFingerprint(signPublicKeyJwk);
  localFingerprintEl.textContent = localFingerprint;
  log(`Empreinte identité locale : ${localFingerprint}`);

  log("Clés publiques exportées");

  ws.send(
    JSON.stringify({
      type: "register",
      username,
      signPublicKeyJwk,
      dhPublicKeyJwk
    })
  );

  log("Identité envoyée au serveur");
}

async function importRemoteSignKey(signPublicKeyJwk) {
  remoteSignPublicKey = await crypto.subtle.importKey(
    "jwk",
    signPublicKeyJwk,
    {
      name: "ECDSA",
      namedCurve: "P-256"
    },
    true,
    ["verify"]
  );

  log("Clé publique de signature du contact importée");
}

async function deriveSharedSecret(remoteDhPublicKeyJwk) {
  log("Import clé publique ECDH du contact...");

  remoteDhPublicKey = await crypto.subtle.importKey(
    "jwk",
    remoteDhPublicKeyJwk,
    {
      name: "ECDH",
      namedCurve: "P-256"
    },
    true,
    []
  );

  log("Calcul du secret partagé...");

  sharedSecretKey = await crypto.subtle.deriveKey(
    {
      name: "ECDH",
      public: remoteDhPublicKey
    },
    dhKeyPair.privateKey,
    {
      name: "AES-GCM",
      length: 256
    },
    true,
    ["encrypt", "decrypt"]
  );

  log("Secret partagé établi");
}

async function exportRawKey(key) {
  return await crypto.subtle.exportKey("raw", key);
}

async function derivePerMessageKey(counter) {
  const rawShared = await exportRawKey(sharedSecretKey);
  const counterBytes = stringToArrayBuffer(`msg-${counter}`);

  const combined = new Uint8Array(rawShared.byteLength + counterBytes.byteLength);
  combined.set(new Uint8Array(rawShared), 0);
  combined.set(new Uint8Array(counterBytes), rawShared.byteLength);

  const digest = await crypto.subtle.digest("SHA-256", combined);

  return await crypto.subtle.importKey(
    "raw",
    digest,
    {
      name: "AES-GCM"
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptMessage(plainText, counter) {
  const iv = randomIv();
  const messageKey = await derivePerMessageKey(counter);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv
    },
    messageKey,
    stringToArrayBuffer(plainText)
  );

  return {
    ciphertext: bufferToBase64(ciphertext),
    iv: bufferToBase64(iv.buffer)
  };
}

async function decryptMessage(ciphertextBase64, ivBase64, counter) {
  const messageKey = await derivePerMessageKey(counter);

  const plaintextBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(base64ToArrayBuffer(ivBase64))
    },
    messageKey,
    base64ToArrayBuffer(ciphertextBase64)
  );

  return arrayBufferToString(plaintextBuffer);
}

async function signPayload(payloadString) {
  const signature = await crypto.subtle.sign(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    signKeyPair.privateKey,
    stringToArrayBuffer(payloadString)
  );

  return bufferToBase64(signature);
}

async function verifyPayload(payloadString, signatureBase64) {
  if (!remoteSignPublicKey) {
    throw new Error("Clé publique de signature du contact absente");
  }

  return await crypto.subtle.verify(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    remoteSignPublicKey,
    base64ToArrayBuffer(signatureBase64),
    stringToArrayBuffer(payloadString)
  );
}

async function sendSecureMessage(plainText) {
  if (!sharedSecretKey) {
    log("Secret partagé non prêt");
    addMessage("Secret partagé non prêt. Attends quelques secondes.", "system", "Système");
    return;
  }

  messageCounter += 1;

  const { ciphertext, iv } = await encryptMessage(plainText, messageCounter);

  const payloadToSign = JSON.stringify({
    from: username,
    to: target,
    ciphertext,
    iv,
    counter: messageCounter
  });

  const signature = await signPayload(payloadToSign);

  const senderDhPublicKeyJwk = await crypto.subtle.exportKey("jwk", dhKeyPair.publicKey);

  ws.send(
    JSON.stringify({
      type: "chat",
      from: username,
      to: target,
      ciphertext,
      iv,
      counter: messageCounter,
      signature,
      senderDhPublicKeyJwk
    })
  );

  addMessage(plainText, "sent", username);
  log(`Message chiffré envoyé à ${target} (compteur=${messageCounter})`);
}

async function handleIncomingChat(data) {
  try {
    if (seenCounters.has(`${data.from}:${data.counter}`)) {
      throw new Error(`Message rejeté : compteur déjà vu (${data.counter})`);
    }

    if (!remoteSignPublicKey) {
      throw new Error("Clé publique de signature distante non chargée");
    }

    const payloadToVerify = JSON.stringify({
      from: data.from,
      to: data.to,
      ciphertext: data.ciphertext,
      iv: data.iv,
      counter: data.counter
    });

    const validSignature = await verifyPayload(payloadToVerify, data.signature);

    if (!validSignature) {
      log("Signature invalide, message rejeté");
      addMessage("Message rejeté : signature invalide", "system", "Système");
      return;
    }

    log("Signature vérifiée avec succès");
    seenCounters.add(`${data.from}:${data.counter}`);

    const plainText = await decryptMessage(data.ciphertext, data.iv, data.counter);

    addMessage(plainText, "received", data.from);
    addMessage(`Signature valide • compteur=${data.counter}`, "system", "Système");
    log(`Message déchiffré reçu de ${data.from}`);
  } catch (error) {
    console.error(error);
    log(`Erreur réception message : ${error.message}`);
    addMessage(`Erreur réception : ${error.message}`, "system", "Système");
  }
}

function connectWebSocket() {
  ws = new WebSocket(`ws://${window.location.host}`);

  ws.addEventListener("open", async () => {
    statusEl.textContent = "Connecté";
    log(`WebSocket connecté pour ${username}`);
    await generateIdentityKeys();
  });

  ws.addEventListener("message", async (event) => {
    const data = JSON.parse(event.data);

    if (data.type === "registered") {
      log(`Utilisateur enregistré : ${data.username}`);
    }

    if (data.type === "user-list") {
      log(`Utilisateurs connectés : ${data.users.join(", ")}`);

      if (data.users.includes(target)) {
        log(`Demande clés publiques de ${target}`);

        ws.send(
          JSON.stringify({
            type: "get-public-keys",
            target
          })
        );
      }
    }

    if (data.type === "public-keys") {
      log(`Clés publiques reçues de ${data.target}`);

      remoteFingerprint = await computeJwkFingerprint(data.signPublicKeyJwk);
      remoteFingerprintEl.textContent = remoteFingerprint;

      verifiedBadgeEl.textContent = "Clé vérifiée ✓";
      verifiedBadgeEl.style.background = "rgba(255,20,147,0.18)";
      verifiedBadgeEl.style.border = "1px solid rgba(255,20,147,0.35)";
      verifiedBadgeEl.style.color = "#ffd0ea";

      log(`Empreinte identité distante (${data.target}) : ${remoteFingerprint}`);

      await importRemoteSignKey(data.signPublicKeyJwk);
      await deriveSharedSecret(data.dhPublicKeyJwk);

      securityStatusEl.textContent = "Session sécurisée";
      securityStatusEl.style.background = "rgba(57,255,20,0.2)";
      securityStatusEl.style.border = "1px solid rgba(57,255,20,0.4)";
      securityStatusEl.style.color = "#39ff14";
    }

    if (data.type === "chat" && data.to === username) {
      await handleIncomingChat(data);
    }

    if (data.type === "error") {
      log(`Erreur serveur : ${data.message}`);
    }
  });

  ws.addEventListener("close", () => {
    statusEl.textContent = "Déconnecté";
    log("WebSocket fermé");
  });

  ws.addEventListener("error", () => {
    statusEl.textContent = "Erreur";
    log("Erreur WebSocket");
  });
}

if (toggleDebugBtn) {
  toggleDebugBtn.addEventListener("click", () => {
    debugVisible = !debugVisible;

    if (debugVisible) {
      debugPanel.style.display = "block";
      logContainer.style.display = "block";
      toggleDebugBtn.textContent = "Masquer détails de sécurité";
    } else {
      debugPanel.style.display = "none";
      logContainer.style.display = "none";
      toggleDebugBtn.textContent = "Afficher détails de sécurité";
    }
  });
}

sendBtn.addEventListener("click", async () => {
  const text = messageInput.value.trim();
  if (!text) return;

  log(`Préparation du message sécurisé pour ${target}`);
  await sendSecureMessage(text);
  messageInput.value = "";
});

connectWebSocket();