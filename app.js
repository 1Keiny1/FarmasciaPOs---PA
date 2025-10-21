// app.js

const express = require("express");
const mysql = require("mysql2");
const bodyParser = require("body-parser");
const bcrypt = require("bcrypt");
const session = require("express-session");

const app = express();

app.use(express.static("public"));
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// Conexión a MySQL
const con = mysql.createConnection({
    host: "localhost",
    user: "root",
    password: "n0m3l0",
    database: "farmaciapos"
});

con.connect((err) => {
    if (err) {
        console.error("Error al conectar a la base de datos:", err);
        process.exit(1);
    } else {
        console.log("Conexión exitosa a la base de datos");
    }
});

app.get("/", (req, res) => {
    res.send("Servidor FarmaciaPOS funcionando correctamente");
});

app.use(session({
  secret: "claveSecreta123", // cualquier clave secreta
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 } // 1 hora
}));

// Ruta de registro
app.post("/register", async (req, res) => {
    try {
        const { nombre, email, rol, contrasena, confirmar_contrasena } = req.body;

        console.log("Datos recibidos:", req.body);

        if (contrasena !== confirmar_contrasena) {
            return res.status(400).send("Las contraseñas no coinciden");
        }

        // Hashear la contraseña
        const hashedPassword = await bcrypt.hash(contrasena, 10);

        const sql = "INSERT INTO usuario (nombre, correo, contrasena, id_rol) VALUES (?, ?, ?, ?)";
        con.query(sql, [nombre, email, hashedPassword, rol], (err, result) => {
            if (err) {
                console.error(err);
                return res.status(500).send("Error al registrar el usuario");
            }
            res.send("Usuario registrado correctamente");
        });

    } catch (error) {
        console.error(error);
        res.status(500).send("Error del servidor");
    }
});

// ------------------ LOGIN ------------------
app.post("/login", async (req, res) => {
  const { email, contrasena } = req.body;

  const sql = "SELECT * FROM usuario WHERE correo = ?";
  con.query(sql, [email], async (err, results) => {
    if (err) return res.status(500).send("Error en el servidor");

    if (results.length === 0) {
      return res.status(401).send("Usuario no encontrado");
    }

    const user = results[0];
    const match = await bcrypt.compare(contrasena, user.contrasena);

    if (!match) {
      return res.status(401).send("Contraseña incorrecta");
    }

    // Guardar datos en sesión
    req.session.user = {
      id: user.id_usuario,
      nombre: user.nombre,
      correo: user.correo,
      rol: user.id_rol
    };

    res.send("Inicio de sesión exitoso");
  });
});

function authMiddleware(req, res, next) {
  if (!req.session.user) return res.status(401).send("No autorizado");
  next();
}

// ------------------ PERFIL (obtener datos del usuario logueado) ------------------
app.get("/perfil", authMiddleware, (req, res) => {
  if (!req.session.user) {
    return res.status(401).send("No has iniciado sesión");
  }

  const id = req.session.user.id;
  const sql = "SELECT id_usuario, nombre, correo, id_rol FROM usuario WHERE id_usuario = ?";

  con.query(sql, [id], (err, result) => {
    if (err) return res.status(500).send("Error al obtener datos del usuario");
    res.json(result[0]);
  });
});

// ------------------ ACTUALIZAR PERFIL ------------------
app.post("/perfil/editar", (req, res) => {
  if (!req.session.user) {
    return res.status(401).send("No autorizado");
  }

  const { nombre, correo } = req.body;
  const id = req.session.user.id;

  const sql = "UPDATE usuario SET nombre = ?, correo = ? WHERE id_usuario = ?";
  con.query(sql, [nombre, correo, id], (err) => {
    if (err) return res.status(500).send("Error al actualizar usuario");

    // Actualiza los datos también en la sesión
    req.session.user.nombre = nombre;
    req.session.user.correo = correo;

    res.send("Perfil actualizado correctamente");
  });
});

// ------------------ CERRAR SESIÓN ------------------
app.get("/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).send("Error al cerrar sesión");
    }
    res.send("Sesión cerrada correctamente");
  });
});


// Puerto
app.listen(5000, () => {
    console.log("Servidor escuchando en el puerto 5000");
});
