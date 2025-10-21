const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const bodyParser = require('body-parser');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'smart-store-secret-key-2024';

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(express.static('public'));

// Database initialization - using file-based SQLite for persistence
const db = new sqlite3.Database('./smartstore.db', (err) => {
    if (err) {
        console.error('Error opening database:', err);
    } else {
        console.log('Connected to SQLite database');
        initializeDatabase();
    }
});

// Initialize database tables and create default admin
function initializeDatabase() {
    // Users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        first_name TEXT NOT NULL,
        last_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        address TEXT,
        phone TEXT,
        user_type TEXT DEFAULT 'customer',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Packages table
    db.run(`CREATE TABLE IF NOT EXISTS packages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tracking_number TEXT UNIQUE,
        customer_id INTEGER,
        weight REAL,
        dimensions TEXT,
        status TEXT DEFAULT 'in-transit-GUY',
        date_received DATE,
        freight REAL,
        handling_fee REAL,
        local_fee REAL DEFAULT 0,
        total_amount REAL,
        FOREIGN KEY (customer_id) REFERENCES users(id)
    )`);

    // Invoices table
    db.run(`CREATE TABLE IF NOT EXISTS invoices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_number TEXT UNIQUE,
        package_id INTEGER,
        customer_id INTEGER,
        issue_date DATE,
        due_date DATE,
        total_due REAL,
        status TEXT DEFAULT 'pending',
        freight REAL,
        handling_fee REAL,
        local_fee REAL,
        FOREIGN KEY (package_id) REFERENCES packages(id),
        FOREIGN KEY (customer_id) REFERENCES users(id)
    )`);

    // Create default admin user
    createDefaultAdmin();
}

// Create default admin user with password 123456
function createDefaultAdmin() {
    const hashedPassword = bcrypt.hashSync('123456', 10);
    
    db.get('SELECT * FROM users WHERE email = ?', ['admin@thesmartstoregy.com'], (err, existingUser) => {
        if (err) {
            console.error('Error checking for existing admin:', err);
            return;
        }
        
        if (existingUser) {
            // Update existing admin password
            db.run(
                `UPDATE users SET password = ?, user_type = ? WHERE email = ?`,
                [hashedPassword, 'admin', 'admin@thesmartstoregy.com'],
                function(updateErr) {
                    if (updateErr) {
                        console.error('Error updating admin password:', updateErr);
                    } else {
                        console.log('✅ Default admin user updated successfully');
                        console.log('📧 Email: admin@thesmartstoregy.com');
                        console.log('🔑 Password: 123456');
                        console.log('👤 User Type: Admin');
                    }
                }
            );
        } else {
            // Create new admin user
            db.run(
                `INSERT INTO users (first_name, last_name, email, password, user_type, phone) 
                 VALUES (?, ?, ?, ?, ?, ?)`,
                ['Admin', 'User', 'admin@thesmartstoregy.com', hashedPassword, 'admin', '(592) 618-3928'],
                function(insertErr) {
                    if (insertErr) {
                        console.error('Error creating admin user:', insertErr);
                    } else {
                        console.log('✅ Default admin user created successfully');
                        console.log('📧 Email: admin@thesmartstoregy.com');
                        console.log('🔑 Password: 123456');
                        console.log('👤 User Type: Admin');
                    }
                }
            );
        }
    });
}

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
};

// Helper function for handling fees
function calculateHandlingFee(weight) {
    const feeStructure = {
        1: 350, 6: 650, 11: 760, 17: 1200, 21: 1500, 26: 2730, 30: 3300,
        35: 4025, 40: 4200, 45: 4725, 50: 5250, 55: 5775, 60: 6300,
        65: 6825, 70: 7350, 75: 7875, 80: 8400, 85: 8925, 90: 9450,
        95: 9975, 100: 10500, 105: 11550, 110: 12100, 115: 12650,
        120: 13200, 125: 13750, 130: 14300, 135: 15525, 140: 16100,
        145: 16675, 150: 17250, 155: 17825, 160: 18400, 165: 18975
    };

    let handlingFee = 0;
    for (const [maxWeight, fee] of Object.entries(feeStructure)) {
        if (weight <= parseInt(maxWeight)) {
            handlingFee = fee;
            break;
        }
    }
    
    if (handlingFee === 0 && Object.keys(feeStructure).length > 0) {
        const maxWeight = Math.max(...Object.keys(feeStructure).map(Number));
        handlingFee = feeStructure[maxWeight];
    }

    return handlingFee;
}

// ==================== AUTHENTICATION ROUTES ====================

app.post('/api/register', (req, res) => {
    const { first_name, last_name, email, password, address, phone } = req.body;

    if (!first_name || !last_name || !email || !password) {
        return res.status(400).json({ error: 'All fields are required' });
    }

    const hashedPassword = bcrypt.hashSync(password, 10);

    db.run(
        `INSERT INTO users (first_name, last_name, email, password, address, phone, user_type) 
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [first_name, last_name, email, hashedPassword, address, phone, 'customer'],
        function(err) {
            if (err) {
                return res.status(400).json({ error: 'Email already exists' });
            }
            
            const token = jwt.sign(
                { userId: this.lastID, userType: 'customer' },
                JWT_SECRET,
                { expiresIn: '24h' }
            );

            res.json({ 
                message: 'User registered successfully', 
                userId: this.lastID,
                token,
                userType: 'customer'
            });
        }
    );
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
    }

    db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
        if (err) {
            console.error('Database error during login:', err);
            return res.status(500).json({ error: 'Database error' });
        }

        if (!user) {
            console.log('Login failed: User not found for email:', email);
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        if (!bcrypt.compareSync(password, user.password)) {
            console.log('Login failed: Invalid password for email:', email);
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const token = jwt.sign(
            { userId: user.id, userType: user.user_type },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({ 
            token, 
            userType: user.user_type, 
            userId: user.id,
            user: {
                id: user.id,
                first_name: user.first_name,
                last_name: user.last_name,
                email: user.email,
                phone: user.phone,
                address: user.address
            }
        });
    });
});

// ==================== PACKAGE ROUTES ====================

app.get('/api/packages', authenticateToken, (req, res) => {
    let query = `SELECT p.*, u.first_name, u.last_name, u.email 
                 FROM packages p 
                 LEFT JOIN users u ON p.customer_id = u.id`;
    let params = [];

    if (req.user.userType === 'customer') {
        query += ' WHERE p.customer_id = ?';
        params = [req.user.userId];
    }

    query += ' ORDER BY p.date_received DESC';

    db.all(query, params, (err, packages) => {
        if (err) {
            console.error('Error fetching packages:', err);
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(packages);
    });
});

app.post('/api/packages', authenticateToken, (req, res) => {
    if (req.user.userType === 'customer') {
        return res.status(403).json({ error: 'Access denied' });
    }

    const { tracking_number, customer_id, weight, dimensions, status, local_fee } = req.body;
    
    if (!tracking_number || !customer_id || !weight) {
        return res.status(400).json({ error: 'Tracking number, customer ID, and weight are required' });
    }
    
    // Calculate freight ($660 per lb)
    const freight = weight * 660;
    
    // Calculate handling fee based on weight brackets
    const handling_fee = calculateHandlingFee(weight);
    
    const total_amount = freight + handling_fee + (parseFloat(local_fee) || 0);

    db.run(
        `INSERT INTO packages (tracking_number, customer_id, weight, dimensions, status, date_received, freight, handling_fee, local_fee, total_amount) 
         VALUES (?, ?, ?, ?, ?, DATE('now'), ?, ?, ?, ?)`,
        [tracking_number, customer_id, weight, dimensions, status || 'in-transit-GUY', freight, handling_fee, local_fee || 0, total_amount],
        function(err) {
            if (err) {
                console.error('Error creating package:', err);
                return res.status(400).json({ error: 'Error creating package: ' + err.message });
            }
            
            const packageId = this.lastID;

            // Create invoice automatically if status is 'available-for-pick'
            if (status === 'available-for-pick') {
                const invoice_number = 'INV-' + Date.now();
                db.run(
                    `INSERT INTO invoices (invoice_number, package_id, customer_id, issue_date, due_date, total_due, status, freight, handling_fee, local_fee) 
                     VALUES (?, ?, ?, DATE('now'), DATE('now', '+7 days'), ?, 'pending', ?, ?, ?)`,
                    [invoice_number, packageId, customer_id, total_amount, freight, handling_fee, local_fee || 0]
                );
            }

            res.json({ 
                message: 'Package created successfully', 
                packageId: packageId,
                freight: freight,
                handling_fee: handling_fee,
                total_amount: total_amount
            });
        }
    );
});

// ==================== INVOICE ROUTES ====================

app.get('/api/invoices', authenticateToken, (req, res) => {
    let query = `SELECT i.*, u.first_name, u.last_name, u.email, p.tracking_number 
                 FROM invoices i 
                 JOIN users u ON i.customer_id = u.id 
                 JOIN packages p ON i.package_id = p.id`;
    let params = [];

    if (req.user.userType === 'customer') {
        query += ' WHERE i.customer_id = ?';
        params = [req.user.userId];
    }

    query += ' ORDER BY i.issue_date DESC';

    db.all(query, params, (err, invoices) => {
        if (err) {
            console.error('Error fetching invoices:', err);
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(invoices);
    });
});

// ==================== CUSTOMER ROUTES ====================

app.get('/api/customers', authenticateToken, (req, res) => {
    if (req.user.userType === 'customer') {
        return res.status(403).json({ error: 'Access denied' });
    }

    db.all('SELECT id, first_name, last_name, email, phone, address, user_type, created_at FROM users WHERE user_type = "customer" ORDER BY created_at DESC', 
    (err, customers) => {
        if (err) {
            console.error('Error fetching customers:', err);
            return res.status(500).json({ error: 'Database error' });
        }
        res.json(customers);
    });
});

// ==================== USER PROFILE ROUTES ====================

app.get('/api/profile', authenticateToken, (req, res) => {
    db.get('SELECT id, first_name, last_name, email, phone, address, user_type FROM users WHERE id = ?', 
    [req.user.userId], (err, user) => {
        if (err) {
            console.error('Error fetching profile:', err);
            return res.status(500).json({ error: 'Database error' });
        }
        if (!user) {
            return res.status(404).json({ error: 'User not found' });
        }
        res.json(user);
    });
});

// ==================== HANDLING FEE CALCULATOR ====================

app.get('/api/calculate-handling-fee/:weight', (req, res) => {
    const weight = parseFloat(req.params.weight);
    if (isNaN(weight)) {
        return res.status(400).json({ error: 'Invalid weight' });
    }

    const handling_fee = calculateHandlingFee(weight);
    const freight = weight * 660;
    const total = freight + handling_fee;

    res.json({
        weight: weight,
        freight: freight,
        handling_fee: handling_fee,
        total: total
    });
});

// ==================== SERVE DASHBOARD PAGES ====================

app.get('/customer-dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'customer-dashboard.html'));
});

app.get('/staff-dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'staff-dashboard.html'));
});

// Basic route
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Simple API test endpoint
app.get('/api/test', (req, res) => {
    res.json({ 
        message: 'The Smart Store API is working!',
        timestamp: new Date().toISOString(),
        version: '1.0.0'
    });
});

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({ 
        status: 'OK',
        database: 'Connected',
        timestamp: new Date().toISOString()
    });
});

app.listen(PORT, () => {
    console.log(`🚀 The Smart Store server running on port ${PORT}`);
    console.log(`🌐 Website: http://localhost:${PORT}`);
    console.log(`🔧 API: http://localhost:${PORT}/api/test`);
    console.log(`❤️  Health: http://localhost:${PORT}/api/health`);
    console.log('\n=== DEFAULT LOGIN CREDENTIALS ===');
    console.log('📧 Email: admin@thesmartstoregy.com');
    console.log('🔑 Password: 123456');
    console.log('👤 User Type: Admin');
    console.log('================================\n');
});