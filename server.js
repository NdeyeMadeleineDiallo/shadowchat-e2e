const express = require("express");
const http = require("http");
const path = require("path");
const WebSocket = require("ws");

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

app.use(express.static(path.join(__dirname, "public")));

const clients = new Map(); // username -> websocket
const identities = new Map(); // username -> { signPublicKeyJwk, dhPublicKeyJwk }

function send(ws, data) {
  ws.send(JSON.stringify(data));
}

function broadcastUserList() {
  const users = Array.from(identities.keys());
  for (const [, ws] of clients.entries()) {
    send(ws, { type: "user-list", users });
  }
}

wss.on("connection", (ws) => {
  console.log("Nouvelle connexion WebSocket");

  ws.on("message", (message) => {
    try {
      const data = JSON.parse(message.toString());

      if (data.type === "register") {
        const { username, signPublicKeyJwk, dhPublicKeyJwk } = data;

        if (!username || !signPublicKeyJwk || !dhPublicKeyJwk) {
          return send(ws, {
            type: "error",
            message: "Données d'enregistrement incomplètes",
          });
        }

        ws.username = username;
        clients.set(username, ws);
        identities.set(username, {
          signPublicKeyJwk,
          dhPublicKeyJwk,
        });

        console.log(`Utilisateur enregistré : ${username}`);

        send(ws, {
          type: "registered",
          username,
        });

        broadcastUserList();
        return;
      }

      if (data.type === "get-public-keys") {
        const { target } = data;
        const targetIdentity = identities.get(target);

        if (!targetIdentity) {
          return send(ws, {
            type: "error",
            message: `Utilisateur ${target} introuvable`,
          });
        }

        return send(ws, {
          type: "public-keys",
          target,
          signPublicKeyJwk: targetIdentity.signPublicKeyJwk,
          dhPublicKeyJwk: targetIdentity.dhPublicKeyJwk,
        });
      }

      if (data.type === "chat") {
        const {
          from,
          to,
          ciphertext,
          iv,
          counter,
          signature,
          senderDhPublicKeyJwk,
        } = data;

        const targetWs = clients.get(to);

        console.log("Message chiffré relayé :", {
          from,
          to,
          ciphertextPreview: String(ciphertext).slice(0, 30) + "...",
          counter,
        });

        if (!targetWs) {
          return send(ws, {
            type: "error",
            message: `Destinataire ${to} non connecté`,
          });
        }

        return send(targetWs, {
          type: "chat",
          from,
          to,
          ciphertext,
          iv,
          counter,
          signature,
          senderDhPublicKeyJwk,
        });
      }

      send(ws, {
        type: "error",
        message: "Type de message inconnu",
      });
    } catch (error) {
      console.error("Erreur traitement message :", error);
      send(ws, {
        type: "error",
        message: "Erreur serveur lors du traitement du message",
      });
    }
  });

  ws.on("close", () => {
    if (ws.username) {
      console.log(`Déconnexion : ${ws.username}`);
      clients.delete(ws.username);
      identities.delete(ws.username);
      broadcastUserList();
    }
  });
});

app.get("/", (req, res) => {
  res.redirect("/mady.html");
});

const PORT = 4000;
server.listen(PORT, () => {
  console.log(`Serveur lancé sur http://localhost:${PORT}`);
});