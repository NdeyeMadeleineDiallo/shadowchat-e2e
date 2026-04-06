
---

# 📄 README COMPLET (À COPIER-COLLER)

👉 Crée un fichier `README.md` à la racine de ton projet et colle ceci :

```markdown
# 🔐 ShadowChat – Chat chiffré de bout en bout

## 📌 Description

ShadowChat est une application de messagerie sécurisée développée avec Node.js et WebSocket.  
Elle permet à deux utilisateurs (Mady et Iba) de communiquer en temps réel avec un chiffrement de bout en bout (End-to-End Encryption).

Le serveur ne peut pas lire les messages : seuls les utilisateurs peuvent les déchiffrer.

---

## 🎯 Objectif du projet

Ce projet a pour objectif de démontrer :

- la mise en place d’un chat temps réel
- l’échange sécurisé de clés
- le chiffrement des messages
- la signature numérique
- la vérification d’intégrité
- une interface utilisateur + mode technique

---

## 🧠 Fonctionnalités

### 🔒 Sécurité

- Génération de clés ECDSA (signature)
- Échange de clés ECDH (secret partagé)
- Chiffrement AES-GCM (256 bits)
- Signature des messages
- Vérification des signatures
- Protection contre les attaques par rejeu
- Empreintes cryptographiques (fingerprints)

---

### 💬 Chat

- Communication en temps réel via WebSocket
- Envoi et réception de messages
- Interface moderne avec avatars
- Horodatage des messages

---

### 🧩 Interface

- Mode utilisateur (simple)
- Mode technique (debug)

Bouton :
➡️ **Afficher détails de sécurité**

Permet de voir :
- empreinte locale
- empreinte distante
- journal technique

---

## 🏗️ Architecture

```

Utilisateur (Mady / Iba)
⇅
WebSocket (temps réel)
⇅
Serveur Node.js

```

⚠️ Le serveur ne déchiffre jamais les messages.

---

## 🛠️ Technologies utilisées

- Node.js
- Express.js
- WebSocket (ws)
- HTML / CSS / JavaScript
- Web Crypto API

---

## 📁 Structure du projet

```

chat-e2e-advanced/
├── server.js
├── package.json
├── public/
│   ├── mady.html
│   ├── iba.html
│   ├── app.js
│   └── style.css

````

---

## ⚙️ Installation

1. Cloner le projet :

```bash
git clone https://github.com/ton-username/shadowchat.git
cd shadowchat
````

2. Installer les dépendances :

```bash
npm install
```

3. Lancer le serveur :

```bash
node server.js
```

---

## 🌐 Utilisation

Ouvrir dans le navigateur :

👉 Onglet 1 :

```
http://localhost:3000/mady.html
```

👉 Onglet 2 :

```
http://localhost:3000/iba.html
```

---

## 🔄 Fonctionnement

1. Les utilisateurs génèrent leurs clés
2. Échange des clés publiques
3. Création d’un secret partagé
4. Chiffrement du message
5. Envoi via WebSocket
6. Vérification + déchiffrement

---

## 🔐 Pourquoi c’est sécurisé ?

* Les messages sont chiffrés côté client
* Le serveur ne voit que des données chiffrées
* Signature pour garantir l’authenticité
* Compteur pour éviter le rejeu

---

## ⚠️ Limites du projet

* Pas de base de données
* Pas d’authentification utilisateur
* Clés non persistées
* Pas de Double Ratchet complet
* Fonctionne en local uniquement

---

## 🎓 Contexte pédagogique

Ce projet a été réalisé dans le cadre d’un TP de sécurisation et partage.

Il met en pratique :

* chiffrement asymétrique
* chiffrement symétrique
* échange de clés
* communication sécurisée

---

## 👨‍💻 Auteur

Projet réalisé par :
**Ndeye Madeleine DIALLO CDSD M2 ISM**

---

## 🚀 Conclusion

ShadowChat démontre qu’il est possible de construire un système de communication sécurisé où le serveur ne peut pas accéder aux messages.

Ce projet constitue une base solide pour comprendre le fonctionnement des applications modernes comme WhatsApp ou Signal.

````

