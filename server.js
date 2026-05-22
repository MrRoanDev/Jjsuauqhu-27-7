const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const fs = require('fs');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkeychangeit';

// Middleware
app.use(cors());
app.use(express.json());

// Limiter pour éviter brute force
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));


app.use('/api/', limiter);

// Lire/écrire la DB
const readDB = () => {
  const data = fs.readFileSync('./db.json');
  return JSON.parse(data);
};

const writeDB = (data) => {
  fs.writeFileSync('./db.json', JSON.stringify(data, null, 2));
};

// Middleware d'authentification
const authMiddleware = (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  
  if (!token) {
    return res.status(401).json({ error: 'Accès refusé' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Token invalide' });
  }
};

// ========== ROUTES ==========

// REGISTER
app.post('/api/register', async (req, res) => {
  const { email, password, name } = req.body;
  
  if (!email || !password) {
    return res.status(400).json({ error: 'Email et mot de passe requis' });
  }
  
  const db = readDB();
  
  // Vérifier si l'utilisateur existe
  if (db.users.find(u => u.email === email)) {
    return res.status(400).json({ error: 'Email déjà utilisé' });
  }
  
  // Hasher le mot de passe
  const hashedPassword = await bcrypt.hash(password, 10);
  
  const newUser = {
    id: Date.now().toString(),
    email,
    password: hashedPassword,
    name: name || '',
    createdAt: new Date().toISOString(),
    profile: {
      avatar: null,
      bio: ''
    }
  };
  
  db.users.push(newUser);
  writeDB(db);
  
  // Générer token
  const token = jwt.sign({ userId: newUser.id }, JWT_SECRET, { expiresIn: '7d' });
  
  res.status(201).json({
    message: 'Inscription réussie',
    token,
    user: {
      id: newUser.id,
      email: newUser.email,
      name: newUser.name
    }
  });
});

// LOGIN
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  
  if (!email || !password) {
    return res.status(400).json({ error: 'Email et mot de passe requis' });
  }
  
  const db = readDB();
  const user = db.users.find(u => u.email === email);
  
  if (!user) {
    return res.status(401).json({ error: 'Identifiants invalides' });
  }
  
  const validPassword = await bcrypt.compare(password, user.password);
  if (!validPassword) {
    return res.status(401).json({ error: 'Identifiants invalides' });
  }
  
  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '7d' });
  
  res.json({
    message: 'Connexion réussie',
    token,
    user: {
      id: user.id,
      email: user.email,
      name: user.name
    }
  });
});

// GET PROFILE (protégé)
app.get('/api/profile', authMiddleware, (req, res) => {
  const db = readDB();
  const user = db.users.find(u => u.id === req.userId);
  
  if (!user) {
    return res.status(404).json({ error: 'Utilisateur non trouvé' });
  }
  
  res.json({
    id: user.id,
    email: user.email,
    name: user.name,
    profile: user.profile,
    createdAt: user.createdAt
  });
});

// UPDATE PROFILE (protégé)
app.put('/api/profile', authMiddleware, async (req, res) => {
  const { name, bio, avatar } = req.body;
  const db = readDB();
  
  const userIndex = db.users.findIndex(u => u.id === req.userId);
  if (userIndex === -1) {
    return res.status(404).json({ error: 'Utilisateur non trouvé' });
  }
  
  if (name) db.users[userIndex].name = name;
  if (bio) db.users[userIndex].profile.bio = bio;
  if (avatar) db.users[userIndex].profile.avatar = avatar;
  
  writeDB(db);
  
  res.json({
    message: 'Profil mis à jour',
    user: {
      id: db.users[userIndex].id,
      email: db.users[userIndex].email,
      name: db.users[userIndex].name,
      profile: db.users[userIndex].profile
    }
  });
});

// LOGOUT (côté client: supprimer le token)
// Pour une sécurité accrue, on peut ajouter une blacklist
const blacklistedTokens = new Set();

app.post('/api/logout', authMiddleware, (req, res) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  blacklistedTokens.add(token);
  res.json({ message: 'Déconnexion réussie' });
});

// Route pour vérifier si token est blacklisté (middleware optionnel)
app.use('/api/protected', (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  if (token && blacklistedTokens.has(token)) {
    return res.status(401).json({ error: 'Token révoqué' });
  }
  next();
});

// Démarrer le serveur
app.listen(PORT, () => {
  console.log(`🚀 API démarrée sur http://localhost:${PORT}`);
});
