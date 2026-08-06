const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// ========== VÉRIFICATION JWT_SECRET ==========
if (!process.env.JWT_SECRET || process.env.JWT_SECRET === 'fallback_secret_change_me') {
    console.warn('⚠️ ATTENTION: JWT_SECRET par défaut utilisé - Changez-le dans .env pour la production');
}
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret_change_me';
const SALT_ROUNDS = 12;

// ========== HEADERS DE SÉCURITÉ SUPPLÉMENTAIRES ==========
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    next();
});

// ========== LOGGING AVEC ANONYMISATION ==========
const logFile = path.join(__dirname, 'logs', 'security.log');
if (!fs.existsSync(path.join(__dirname, 'logs'))) {
    fs.mkdirSync(path.join(__dirname, 'logs'), { recursive: true });
}

function anonymizeIP(ip) {
    if (!ip) return 'unknown';
    if (ip.includes(':')) {
        const parts = ip.split(':');
        return `${parts[0]}:${parts[1]}::/32`;
    }
    const parts = ip.split('.');
    if (parts.length === 4) {
        return `${parts[0]}.${parts[1]}.0.0`;
    }
    return ip;
}

function securityLog(action, details, ip = 'unknown') {
    const timestamp = new Date().toISOString();
    const anonymizedIp = anonymizeIP(ip);
    
    const safeDetails = {};
    if (details && typeof details === 'object') {
        for (const [key, value] of Object.entries(details)) {
            if (key === 'password' || key === 'email' || key === 'contact_value') {
                safeDetails[key] = '[REDACTED]';
            } else {
                safeDetails[key] = value;
            }
        }
    } else {
        Object.assign(safeDetails, details);
    }
    
    const logEntry = `[${timestamp}] ${action} - IP: ${anonymizedIp} - ${JSON.stringify(safeDetails)}\n`;
    fs.appendFileSync(logFile, logEntry);
    console.log(`🔒 ${logEntry.trim()}`);
}

// ========== MIDDLEWARES SÉCURISÉS ==========
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com"],
            styleSrcElem: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com"],
            fontSrc: ["'self'", "https://fonts.gstatic.com", "https://cdnjs.cloudflare.com"],
            scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", "https://cdn.jsdelivr.net", "https://cdnjs.cloudflare.com"],
            scriptSrcAttr: ["'unsafe-inline'"],
            imgSrc: ["'self'", "data:", "https:"],
            connectSrc: ["'self'", "https://cdn.jsdelivr.net"],
        },
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    }
}));

// CORS pour Render
app.use(cors({
    origin: process.env.NODE_ENV === 'production' 
        ? ['https://*.onrender.com', 'http://localhost:3000'] 
        : ['http://localhost:3000', 'http://127.0.0.1:3000'],
    credentials: true
}));

app.use(express.json({ limit: '10kb' }));
app.use(express.static('.'));

// ========== ROUTES POUR RENDER ==========
// Servir les pages principales
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

app.get('/portfolio', (req, res) => {
    res.sendFile(path.join(__dirname, 'portfolio.html'));
});

app.get('/siteweb', (req, res) => {
    res.sendFile(path.join(__dirname, 'siteweb.html'));
});

// Rate limiting global
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: 'Trop de requêtes',
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => req.ip
});
app.use('/api/', limiter);

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: 'Trop de tentatives de connexion, veuillez réessayer dans 15 minutes',
    skipSuccessfulRequests: true,
    keyGenerator: (req) => req.ip
});

// ========== VALIDATION RENFORCÉE ==========
function isValidEmail(email) {
    const emailRegex = /^[^\s@]+@([^\s@]+\.)+[^\s@]+$/;
    return emailRegex.test(email) && email.length <= 254;
}

const validateLead = [
    body('nom').trim().isLength({ min: 2, max: 50 }).escape(),
    body('prenom').trim().isLength({ min: 2, max: 50 }).escape(),
    body('formule').optional().isString(),
    body('contact_method').isIn(['whatsapp', 'email', 'telephone', 'instagram', 'tiktok', 'github']),
    body('contact_value').trim().isLength({ min: 1, max: 100 }).escape(),
    body('message').optional().trim().isLength({ max: 500 }).escape(),
    (req, res, next) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            securityLog('VALIDATION_FAILED', errors.array(), req.ip);
            return res.status(400).json({ errors: errors.array() });
        }
        next();
    }
];

const validateClient = [
    body('prenom').trim().isLength({ min: 2, max: 50 }).escape(),
    body('email').custom(isValidEmail).normalizeEmail(),
    body('telephone').optional().matches(/^[0-9+\s-]{8,20}$/),
    body('formule').isIn(['decouverte', 'evolution', 'premium']),
    body('sous_domaine').optional().isURL(),
    body('notes').optional().isLength({ max: 500 }).escape(),
    (req, res, next) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            securityLog('VALIDATION_FAILED_CLIENT', errors.array(), req.ip);
            return res.status(400).json({ errors: errors.array() });
        }
        next();
    }
];

// ========== BASE DE DONNÉES ==========
const db = new sqlite3.Database('database.sqlite');
db.run('PRAGMA foreign_keys = ON');

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        prenom VARCHAR(100) NOT NULL,
        email VARCHAR(200) UNIQUE NOT NULL,
        telephone VARCHAR(50),
        formule VARCHAR(50) DEFAULT 'decouverte',
        statut VARCHAR(20) DEFAULT 'actif',
        date_creation DATE DEFAULT CURRENT_DATE,
        sous_domaine VARCHAR(200),
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS visites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        page VARCHAR(200),
        ip VARCHAR(50),
        user_agent TEXT,
        date_visite TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS leads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type VARCHAR(50),
        service VARCHAR(100),
        nom VARCHAR(100),
        prenom VARCHAR(100),
        formule VARCHAR(50),
        contact_method VARCHAR(50),
        contact_value TEXT,
        message TEXT,
        date DATE DEFAULT CURRENT_DATE,
        traite BOOLEAN DEFAULT 0,
        ip VARCHAR(50)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username VARCHAR(100) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS admin_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        admin_id INTEGER,
        action VARCHAR(200),
        details TEXT,
        ip VARCHAR(50),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(admin_id) REFERENCES admins(id)
    )`);

    db.get("SELECT * FROM admins WHERE username = 'admin'", (err, row) => {
        if (!row) {
            bcrypt.hash('admin123', SALT_ROUNDS, (err, hash) => {
                if (!err) {
                    db.run("INSERT INTO admins (username, password_hash) VALUES (?, ?)", ['admin', hash]);
                    securityLog('DEFAULT_ADMIN_CREATED', 'Compte admin créé par défaut');
                    console.log('✅ Admin créé: admin / admin123');
                    console.log('⚠️ Veuillez changer le mot de passe admin dès la première connexion');
                }
            });
        }
    });
});

// ========== FONCTIONS UTILITAIRES ==========
function sanitizeFolderName(name) {
    return name.toLowerCase()
        .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-z0-9]/g, '_')
        .substring(0, 50);
}

function generateToken(adminId, username) {
    return jwt.sign({ id: adminId, username }, JWT_SECRET, { expiresIn: '24h' });
}

function verifyToken(token) {
    try {
        return jwt.verify(token, JWT_SECRET);
    } catch(e) {
        return null;
    }
}

function authenticateAdmin(req, res, next) {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Non authentifié' });
    const decoded = verifyToken(token);
    if (!decoded) return res.status(401).json({ error: 'Token invalide' });
    req.admin = decoded;
    next();
}

// ========== API ROUTES ==========
app.post('/api/visite', (req, res) => {
    const { page, userAgent } = req.body;
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    db.run('INSERT INTO visites (page, ip, user_agent) VALUES (?, ?, ?)',
        [page || '/', ip, userAgent || ''],
        () => res.json({ success: true })
    );
});

app.post('/api/lead', validateLead, (req, res) => {
    const { type, service, nom, prenom, formule, contact_method, contact_value, message } = req.body;
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    
    db.run(
        `INSERT INTO leads (type, service, nom, prenom, formule, contact_method, contact_value, message, ip) 
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [type || 'site_vie', service || null, nom, prenom, formule, contact_method, contact_value, message || '', ip],
        (err) => {
            if (err) {
                securityLog('LEAD_ERROR', err.message, ip);
                res.status(500).json({ error: 'Erreur interne' });
            } else {
                securityLog('LEAD_CREATED', { formule, contact_method, nom, prenom }, ip);
                res.json({ success: true });
            }
        }
    );
});

app.post('/api/admin/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    
    securityLog('LOGIN_ATTEMPT', { username }, ip);
    
    db.get('SELECT * FROM admins WHERE username = ?', [username], async (err, admin) => {
        if (err || !admin) {
            securityLog('LOGIN_FAILED', 'Utilisateur inexistant', ip);
            return res.status(401).json({ error: 'Identifiants incorrects' });
        }
        
        const match = await bcrypt.compare(password, admin.password_hash);
        if (!match) {
            securityLog('LOGIN_FAILED', 'Mot de passe incorrect', ip);
            return res.status(401).json({ error: 'Identifiants incorrects' });
        }
        
        const token = generateToken(admin.id, admin.username);
        securityLog('LOGIN_SUCCESS', { username }, ip);
        
        db.run('INSERT INTO admin_logs (admin_id, action, details, ip) VALUES (?, ?, ?, ?)',
            [admin.id, 'LOGIN', 'Connexion réussie', ip]);
        
        res.json({ success: true, token, username: admin.username });
    });
});

app.get('/api/admin/stats', authenticateAdmin, (req, res) => {
    const today = new Date().toISOString().split('T')[0];
    const weekAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
    const monthAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
    const yearAgo = new Date(Date.now() - 365 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];

    db.get('SELECT COUNT(*) as total FROM visites', [], (err, total) => {
        db.get('SELECT COUNT(*) as total FROM visites WHERE date(date_visite) = ?', [today], (err, todayV) => {
            db.get('SELECT COUNT(*) as total FROM visites WHERE date(date_visite) >= ?', [weekAgo], (err, weekV) => {
                db.get('SELECT COUNT(*) as total FROM visites WHERE date(date_visite) >= ?', [monthAgo], (err, monthV) => {
                    db.get('SELECT COUNT(*) as total FROM visites WHERE date(date_visite) >= ?', [yearAgo], (err, yearV) => {
                        db.get('SELECT COUNT(*) as total FROM leads WHERE date(date) = ?', [today], (err, todayL) => {
                            db.get('SELECT COUNT(*) as total FROM leads', [], (err, totalL) => {
                                db.get('SELECT COUNT(*) as total FROM leads WHERE traite = 0', [], (err, nonTraites) => {
                                    db.get('SELECT COUNT(*) as total FROM clients WHERE statut = "actif"', [], (err, actifs) => {
                                        res.json({
                                            visits: { total: total?.total || 0, today: todayV?.total || 0, week: weekV?.total || 0, month: monthV?.total || 0, year: yearV?.total || 0 },
                                            leads: { today: todayL?.total || 0, total: totalL?.total || 0, nonTraites: nonTraites?.total || 0 },
                                            clientsActifs: actifs?.total || 0
                                        });
                                    });
                                });
                            });
                        });
                    });
                });
            });
        });
    });
});

app.get('/api/admin/leads', authenticateAdmin, (req, res) => {
    db.all('SELECT * FROM leads ORDER BY date DESC', [], (err, leads) => {
        if (err) {
            res.json([]);
        } else {
            res.json(leads);
        }
    });
});

app.get('/api/admin/clients', authenticateAdmin, (req, res) => {
    db.all('SELECT * FROM clients ORDER BY created_at DESC', [], (err, clients) => {
        res.json(clients || []);
    });
});

app.post('/api/admin/clients', authenticateAdmin, validateClient, (req, res) => {
    const { prenom, email, telephone, formule, sous_domaine, notes } = req.body;
    const date = new Date().toISOString().split('T')[0];
    const safePrenom = sanitizeFolderName(prenom);
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    
    db.run(
        `INSERT INTO clients (prenom, email, telephone, formule, statut, date_creation, sous_domaine, notes)
         VALUES (?, ?, ?, ?, 'actif', ?, ?, ?)`,
        [prenom, email, telephone, formule, date, sous_domaine, notes],
        function(err) {
            if (err) {
                securityLog('CLIENT_CREATION_ERROR', err.message, ip);
                return res.status(500).json({ error: err.message });
            }
            
            const clientFolder = path.join(__dirname, 'clients', safePrenom);
            if (!fs.existsSync(clientFolder)) {
                fs.mkdirSync(clientFolder, { recursive: true });
                const clientHtml = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>${prenom} - Site de Vie</title></head><body style="font-family:sans-serif;text-align:center;padding:2rem;"><h1>🎂 ${prenom} - Site de Vie</h1><p>Bienvenue sur votre site personnel.</p><p id="statusMsg">Ce site est actuellement <strong>actif</strong>.</p><hr><p style="color:#666;">MonSiteDeVie</p><script>async function checkStatus(){try{const res=await fetch('/api/client/status/${safePrenom}');const data=await res.json();if(!data.active){document.body.innerHTML='<div style="padding:4rem;"><h1>⛔ Site indisponible</h1><p>Ce site a été désactivé.</p></div>';}}catch(e){}}
                checkStatus();fetch('/api/visite',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({page:window.location.pathname})});</script></body></html>`;
                fs.writeFileSync(path.join(clientFolder, 'index.html'), clientHtml);
            }
            
            securityLog('CLIENT_CREATED', { id: this.lastID, prenom, email }, ip);
            res.json({ id: this.lastID, success: true });
        }
    );
});

app.get('/api/client/status/:folder', (req, res) => {
    const folder = req.params.folder;
    db.get('SELECT statut FROM clients WHERE prenom = ?', [folder.replace(/_/g, ' ')], (err, client) => {
        res.json({ active: client?.statut === 'actif' });
    });
});

app.put('/api/admin/clients/:id/status', authenticateAdmin, (req, res) => {
    const { statut } = req.body;
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    db.run('UPDATE clients SET statut = ? WHERE id = ?', [statut, req.params.id], (err) => {
        securityLog('CLIENT_STATUS_CHANGE', { id: req.params.id, newStatus: statut, admin: req.admin.username }, ip);
        res.json({ success: !err });
    });
});

app.delete('/api/admin/clients/:id', authenticateAdmin, (req, res) => {
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    db.get('SELECT prenom FROM clients WHERE id = ?', [req.params.id], (err, client) => {
        if (client) {
            const folder = path.join(__dirname, 'clients', sanitizeFolderName(client.prenom));
            if (fs.existsSync(folder)) fs.rmSync(folder, { recursive: true, force: true });
        }
        db.run('DELETE FROM clients WHERE id = ?', [req.params.id], () => {
            securityLog('CLIENT_DELETED', { id: req.params.id, prenom: client?.prenom, admin: req.admin.username }, ip);
            res.json({ success: true });
        });
    });
});

app.put('/api/admin/leads/:id/traite', authenticateAdmin, (req, res) => {
    db.run('UPDATE leads SET traite = 1 WHERE id = ?', [req.params.id], (err) => {
        if (err) res.status(500).json({ error: err.message });
        else res.json({ success: true });
    });
});

app.get('/api/admin/visits/chart', authenticateAdmin, (req, res) => {
    db.all(`
        SELECT date(date_visite) as jour, COUNT(*) as total
        FROM visites WHERE date_visite >= date('now', '-30 days')
        GROUP BY date(date_visite) ORDER BY jour ASC
    `, [], (err, data) => {
        res.json(data || []);
    });
});

app.get('/api/admin/logs', authenticateAdmin, (req, res) => {
    db.all('SELECT * FROM admin_logs ORDER BY created_at DESC LIMIT 100', [], (err, logs) => {
        res.json(logs || []);
    });
});

app.post('/api/admin/change-password', authenticateAdmin, async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    const adminId = req.admin.id;
    const ip = anonymizeIP(req.ip || req.connection.remoteAddress);
    
    if (!newPassword || newPassword.length < 6) {
        return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 6 caractères' });
    }
    
    db.get('SELECT * FROM admins WHERE id = ?', [adminId], async (err, admin) => {
        if (err || !admin) return res.status(401).json({ error: 'Admin non trouvé' });
        
        const match = await bcrypt.compare(currentPassword, admin.password_hash);
        if (!match) {
            securityLog('PASSWORD_CHANGE_FAILED', 'Mot de passe actuel incorrect', ip);
            return res.status(401).json({ error: 'Mot de passe actuel incorrect' });
        }
        
        const newHash = await bcrypt.hash(newPassword, SALT_ROUNDS);
        db.run('UPDATE admins SET password_hash = ? WHERE id = ?', [newHash, adminId], (err) => {
            if (err) {
                securityLog('PASSWORD_CHANGE_ERROR', err.message, ip);
                res.status(500).json({ error: 'Erreur interne' });
            } else {
                securityLog('PASSWORD_CHANGED', `Admin ${admin.username} a changé son mot de passe`, ip);
                res.json({ success: true });
            }
        });
    });
});

app.get('/client/:folder', (req, res) => {
    const safeFolder = sanitizeFolderName(req.params.folder);
    const basePath = path.resolve(__dirname, 'clients');
    const resolvedPath = path.resolve(basePath, safeFolder);
    
    if (!resolvedPath.startsWith(basePath)) {
        return res.status(403).send('Accès interdit');
    }
    
    const filePath = path.join(resolvedPath, 'index.html');
    if (fs.existsSync(filePath)) {
        res.sendFile(filePath);
    } else {
        res.status(404).send('Site non trouvé');
    }
});

// ========== GESTION DES ERREURS (pour Render) ==========
app.use((req, res) => {
    res.status(404).send('Page non trouvée');
});

app.use((err, req, res, next) => {
    console.error('Erreur serveur:', err);
    res.status(500).send('Erreur interne du serveur');
});

// ========== DÉMARRAGE ==========
app.listen(PORT, () => {
    console.log('\n' + '='.repeat(50));
    console.log(`🚀 SERVEUR LANCÉ - MODE SÉCURISÉ`);
    console.log('='.repeat(50));
    console.log(`📁 Site vitrine : http://localhost:${PORT}/`);
    console.log(`👑 Admin : http://localhost:${PORT}/admin`);
    console.log(`📂 Portfolio : http://localhost:${PORT}/portfolio`);
    console.log(`🌐 Site Web : http://localhost:${PORT}/siteweb`);
    console.log(`🔐 Identifiants admin : admin / admin123`);
    console.log(`📝 Logs sécurité : ./logs/security.log`);
    console.log(`🛡️ Sécurité: IP anonymisées, headers renforcés, path traversal protégé`);
    console.log('='.repeat(50) + '\n');
});