const express = require('express');
const multer = require('multer');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');

// Load environment variables
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const NODE_ENV = process.env.NODE_ENV || 'development';

console.log(`🌍 Environment: ${NODE_ENV}`);
console.log(`🔑 Using ${process.env.JWT_SECRET ? 'custom' : 'default'} JWT secret`);

// ===== MIDDLEWARE =====
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", "data:", "https:"],
            connectSrc: ["'self'", "http://localhost:3000"],
        },
    },
}));
app.use(cors({
    origin: ['http://localhost:3000', 'file://', 'null'],
    credentials: true
}));
app.use(express.json({
    limit: '10mb'
}));
app.use(express.urlencoded({
    extended: true
}));
app.use(express.static('.'));

// Rate limiting
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // limit each IP to 100 requests per windowMs
    message: 'Too many requests from this IP, please try again later.'
});
app.use('/api/', limiter);

// ===== DATABASE SETUP =====
const db = new sqlite3.Database('paramed.db');

// Initialize database tables
db.serialize(() => {
    // Messages table
    db.run(`CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL,
        phone TEXT,
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        is_read BOOLEAN DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Gallery table
    db.run(`CREATE TABLE IF NOT EXISTS gallery (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        original_name TEXT NOT NULL,
        alt_text TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Admin users table
    db.run(`CREATE TABLE IF NOT EXISTS admin_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Create default admin user if not exists
    const defaultPassword = bcrypt.hashSync('admin123', 10);
    db.run(`INSERT OR IGNORE INTO admin_users (username, password) VALUES (?, ?)`,
        ['admin', defaultPassword]);
});

// ===== MULTER CONFIGURATION FOR FILE UPLOADS =====
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadDir = 'uploads/gallery';
        if (!fs.existsSync(uploadDir)) {
            fs.mkdirSync(uploadDir, {
                recursive: true
            });
        }
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({
    storage: storage,
    limits: {
        fileSize: 5 * 1024 * 1024 // 5MB limit
    },
    fileFilter: (req, file, cb) => {
        const allowedTypes = /jpeg|jpg|png|gif|webp/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);

        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'));
        }
    }
});

// ===== AUTHENTICATION MIDDLEWARE =====
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
            error: 'Access token required'
        });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({
                error: 'Invalid or expired token'
            });
        }
        req.user = user;
        next();
    });
};

// ===== API ROUTES =====

// Contact form submission
app.post('/api/contact', async (req, res) => {
    try {
        console.log('📧 Contact form submission:', req.body);
        console.log('📧 Content-Type:', req.get('Content-Type'));

        const {
            name,
            email,
            phone,
            subject,
            message
        } = req.body;

        if (!name || !email || !subject || !message) {
            return res.status(400).json({
                error: 'All required fields must be filled'
            });
        }

        // Email validation
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({
                error: 'Invalid email format'
            });
        }

        db.run(
            'INSERT INTO messages (name, email, phone, subject, message) VALUES (?, ?, ?, ?, ?)',
            [name, email, phone || null, subject, message],
            function(err) {
                if (err) {
                    console.error('Database error:', err);
                    return res.status(500).json({
                        error: 'Failed to save message'
                    });
                }
                res.json({
                    success: true,
                    message: 'Message sent successfully'
                });
            }
        );
    } catch (error) {
        console.error('Contact form error:', error);
        res.status(500).json({
            error: 'Internal server error'
        });
    }
});

// Admin login
app.post('/api/admin/login', async (req, res) => {
    try {
        console.log('🔐 Admin login attempt:', req.body);
        const {
            username,
            password
        } = req.body;

        if (!username || !password) {
            console.log('❌ Missing credentials');
            return res.status(400).json({
                error: 'Username and password required'
            });
        }

        db.get(
            'SELECT * FROM admin_users WHERE username = ?',
            [username],
            (err, user) => {
                if (err) {
                    console.error('Database error:', err);
                    return res.status(500).json({
                        error: 'Database error'
                    });
                }

                if (!user) {
                    console.log('❌ User not found:', username);
                    return res.status(401).json({
                        error: 'Invalid credentials'
                    });
                }

                console.log('👤 User found:', username);
                const isValidPassword = bcrypt.compareSync(password, user.password);
                if (!isValidPassword) {
                    console.log('❌ Password mismatch for user:', username);
                    return res.status(401).json({
                        error: 'Invalid credentials'
                    });
                }

                console.log('✅ Password match for user:', username);
                const token = jwt.sign({
                        id: user.id,
                        username: user.username
                    },
                    JWT_SECRET, {
                        expiresIn: '24h'
                    }
                );

                console.log('🎫 Token generated for user:', username);
                res.json({
                    success: true,
                    token
                });
            }
        );
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            error: 'Internal server error'
        });
    }
});

// Get all messages (public endpoint for wiadomosci page)
app.get('/api/messages', (req, res) => {
    console.log('📥 Fetching messages...');
    db.all(
        'SELECT * FROM messages ORDER BY created_at DESC',
        (err, messages) => {
            if (err) {
                console.error('❌ Database error:', err);
                return res.status(500).json({
                    error: 'Failed to fetch messages'
                });
            }
            console.log(`✅ Fetched ${messages.length} messages`);
            res.json(messages);
        }
    );
});

// Mark message as read (public endpoint)
app.put('/api/messages/:id/read', (req, res) => {
    const messageId = req.params.id;

    db.run(
        'UPDATE messages SET is_read = 1 WHERE id = ?',
        [messageId],
        function(err) {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Database error'
                });
            }

            if (this.changes === 0) {
                return res.status(404).json({
                    error: 'Message not found'
                });
            }

            res.json({
                success: true
            });
        }
    );
});

// Delete message (public endpoint)
app.delete('/api/messages/:id', (req, res) => {
    const messageId = req.params.id;

    db.run(
        'DELETE FROM messages WHERE id = ?',
        [messageId],
        function(err) {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Database error'
                });
            }

            if (this.changes === 0) {
                return res.status(404).json({
                    error: 'Message not found'
                });
            }

            res.json({
                success: true
            });
        }
    );
});

// Get all messages (admin only)
app.get('/api/admin/messages', authenticateToken, (req, res) => {
    db.all(
        'SELECT * FROM messages ORDER BY created_at DESC',
        (err, messages) => {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Failed to fetch messages'
                });
            }
            res.json(messages);
        }
    );
});

// Mark message as read (admin only)
app.put('/api/admin/messages/:id/read', authenticateToken, (req, res) => {
    const messageId = req.params.id;

    db.run(
        'UPDATE messages SET is_read = 1 WHERE id = ?',
        [messageId],
        function(err) {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Failed to update message'
                });
            }
            res.json({
                success: true
            });
        }
    );
});

// Delete message (admin only)
app.delete('/api/admin/messages/:id', authenticateToken, (req, res) => {
    const messageId = req.params.id;

    db.run(
        'DELETE FROM messages WHERE id = ?',
        [messageId],
        function(err) {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Failed to delete message'
                });
            }
            res.json({
                success: true
            });
        }
    );
});

// Get all gallery images (admin only)
app.get('/api/admin/gallery', authenticateToken, (req, res) => {
    db.all(
        'SELECT * FROM gallery ORDER BY created_at DESC',
        (err, images) => {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Failed to fetch gallery'
                });
            }
            res.json(images);
        }
    );
});

// Upload gallery image (admin only)
app.post('/api/admin/gallery/upload', authenticateToken, upload.single('image'), (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({
                error: 'No image file provided'
            });
        }

        const {
            alt_text
        } = req.body;

        db.run(
            'INSERT INTO gallery (filename, original_name, alt_text) VALUES (?, ?, ?)',
            [req.file.filename, req.file.originalname, alt_text || ''],
            function(err) {
                if (err) {
                    console.error('Database error:', err);
                    return res.status(500).json({
                        error: 'Failed to save image info'
                    });
                }
                res.json({
                    success: true,
                    image: {
                        id: this.lastID,
                        filename: req.file.filename,
                        original_name: req.file.originalname,
                        alt_text: alt_text || ''
                    }
                });
            }
        );
    } catch (error) {
        console.error('Upload error:', error);
        res.status(500).json({
            error: 'Upload failed'
        });
    }
});

// Delete gallery image (admin only)
app.delete('/api/admin/gallery/:id', authenticateToken, (req, res) => {
    const imageId = req.params.id;

    // First get the filename to delete the file
    db.get(
        'SELECT filename FROM gallery WHERE id = ?',
        [imageId],
        (err, image) => {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Database error'
                });
            }

            if (!image) {
                return res.status(404).json({
                    error: 'Image not found'
                });
            }

            // Delete from database
            db.run(
                'DELETE FROM gallery WHERE id = ?',
                [imageId],
                function(err) {
                    if (err) {
                        console.error('Database error:', err);
                        return res.status(500).json({
                            error: 'Failed to delete image'
                        });
                    }

                    // Delete file from filesystem
                    const filePath = path.join('uploads/gallery', image.filename);
                    fs.unlink(filePath, (err) => {
                        if (err) {
                            console.error('File deletion error:', err);
                        }
                    });

                    res.json({
                        success: true
                    });
                }
            );
        }
    );
});

// Get public gallery images
app.get('/api/gallery', (req, res) => {
    db.all(
        'SELECT id, filename, alt_text FROM gallery ORDER BY created_at DESC',
        (err, images) => {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    error: 'Failed to fetch gallery'
                });
            }
            res.json(images);
        }
    );
});

// Serve uploaded images
app.use('/uploads', express.static('uploads'));

// ===== ADMIN PANEL ROUTES =====

// Messages HTML (working page)
app.get('/messages', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';");
    res.sendFile(path.join(__dirname, 'messages.html'));
});


// Wiadomości HTML (prosta strona) - backup route
app.get('/wiadomosci', (req, res) => {
    res.sendFile(path.join(__dirname, 'wiadomosci.html'));
});

// Admin panel HTML
app.get('/admin', (req, res) => {
    const {
        username,
        password
    } = req.query;

    // Check if credentials are provided in URL
    if (username && password) {
        // Simple credential check (for URL access)
        if (username === 'admin' && password === 'admin123') {
            // Generate JWT token
            const token = jwt.sign({
                username: 'admin'
            }, JWT_SECRET, {
                expiresIn: '24h'
            });

            // Send HTML with auto-login script
            const adminHtml = fs.readFileSync(path.join(__dirname, 'admin.html'), 'utf8');
            const autoLoginScript = `
                <script>
                    // Auto-login with token
                    localStorage.setItem('adminToken', '${token}');
                    window.location.href = '/admin';
                </script>
            `;

            const modifiedHtml = adminHtml.replace('</head>', autoLoginScript + '</head>');
            return res.send(modifiedHtml);
        } else {
            return res.status(401).send(`
                <!DOCTYPE html>
                <html>
                <head><title>Błąd logowania</title></head>
                <body style="font-family: Arial; text-align: center; padding: 50px;">
                    <h1>❌ Błąd logowania</h1>
                    <p>Nieprawidłowe dane logowania w URL</p>
                    <a href="/admin">Spróbuj ponownie</a>
                </body>
                </html>
            `);
        }
    }

    res.sendFile(path.join(__dirname, 'admin.html'));
});

// ===== ERROR HANDLING =====
app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        if (error.code === 'LIMIT_FILE_SIZE') {
            return res.status(400).json({
                error: 'File too large. Maximum size is 5MB.'
            });
        }
    }

    console.error('Server error:', error);
    res.status(500).json({
        error: 'Internal server error'
    });
});

// 404 handler
app.use((req, res) => {
    res.status(404).json({
        error: 'Route not found'
    });
});

// ===== SERVER START =====
app.listen(PORT, () => {
    console.log(`🚀 Paramed Group server running on port ${PORT}`);
    console.log(`📧 Contact form: http://localhost:${PORT}/api/contact`);
    console.log(`🔐 Admin panel: http://localhost:${PORT}/admin`);
    console.log(`📸 Gallery API: http://localhost:${PORT}/api/gallery`);
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\n🛑 Shutting down server...');
    db.close((err) => {
        if (err) {
            console.error('Error closing database:', err);
        } else {
            console.log('✅ Database connection closed');
        }
        process.exit(0);
    });
});