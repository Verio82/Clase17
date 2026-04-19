//Servidor basico de express
const express = require('express');
const crypto = require('crypto');

const fs = require('fs');
const path = require('path');

const dotenv = require('dotenv');
dotenv.config();

const jwt = require('jsonwebtoken');
const secretKey = process.env.JWT_SECRET;

const helmet = require('helmet');

const morgan = require('morgan');
const winston = require('winston');

const rateLimit = require('express-rate-limit');

const usernameGuardado = process.env.user;
const passwordGuardado = process.env.password;

const port = process.env.PORT || 3000;

// Configurar Winston para el registro de logs
const logger = winston.createLogger({
    level: 'info',
    format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.json()
    ),
    transports: [
        new winston.transports.File({ filename: 'error.log', level: 'error' }),
        new winston.transports.File({ filename: 'combined.log' })
    ]
});

const logStream = fs.createWriteStream(path.join(__dirname, 'access.log'), { flags: 'a' });


const app = express();

app.use(express.json());

app.use(morgan('combined', { stream: logStream }));

app.use(helmet());

//let usuarioAutenticado = false;

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutos
    max: 5, // Limitar a 5 solicitudes por IP
    message: 'Demasiados intentos, por favor intente mas tarde'
});


function compararSeguro(input, password) {
    const buffer1 = Buffer.from(input, 'utf8');
    const buffer2 = Buffer.from(password, 'utf8');

    if (buffer1.length !== buffer2.length) {
        return false;
    }

    return crypto.timingSafeEqual(buffer1, buffer2);
}

const verificarToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'Token requerido' });
    }

    jwt.verify(token, secretKey, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Token inválido o expirado' });
        }
        req.user = user;
        next();
    });
};

//Definir endpoint login que reciba un POST con un JSON con el usuario y contraseña
app.post('/login', limiter, (req, res) => {

    //Recibir el JSON con el usuario y contraseña
    
    const { username, password } = req.body;
    
    if (!username || !password) {

        return res.status(400).json({ message: 'Faltan campos de usuario o contraseña' });
    }    
    const passwordValida = compararSeguro(password, passwordGuardado);
    
    //Validar el usuario y contraseña
    if (username === usernameGuardado && passwordValida) {
        const token = jwt.sign({ username }, secretKey, { expiresIn: '1h' });
        res.json({ message: 'Login exitoso', token });
        logger.info('Login exitoso');
    } else {
        res.status(401).json({ message: 'Usuario o contraseña incorrectos' });
        logger.error('Intento de login fallido');
    }
});

//const verificarAutenticacion = (req, res, next) => {
//    if (usuarioAutenticado) {
//        next();
//    } else {
//        res.status(401).json({ message: 'Acceso denegado. Debe iniciar sesión' });
//        logger.error('Intento de acceso a datos seguros sin autenticar');
//    }
//};

//Definir un endpoint datos seguros que solo puedan ver los usuarios autenticados
app.get('/datos-seguros', verificarToken, (req, res) => {
    res.json({ message: 'Estos son datos seguros', user: req.user.username });
    logger.info('Acceso a datos seguros');
});

app.listen(port, () => {
    console.log(`Servidor escuchando en http://localhost:${port}`);
});