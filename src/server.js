import express from 'express';
import req from 'express/lib/request.js';

import Database from "better-sqlite3";

const db = new Database("estudos.db");

db.pragma("foreign_keys = ON");

// Criar tabela de usuários
db.exec(`
  CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    senha TEXT NOT NULL
  );
`);

// Criar tabela de matérias
db.exec(`
  CREATE TABLE IF NOT EXISTS materias (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    descricao TEXT,
    professor TEXT,
    carga_horaria REAL NOT NULL,
    usuarioId INTEGER NOT NULL,
    FOREIGN KEY (usuarioId) REFERENCES usuarios(id)
  );
`);

// Criar tabela de tarefas
db.exec(`
  CREATE TABLE IF NOT EXISTS tarefas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    titulo TEXT NOT NULL,
    descricao TEXT,
    data_entrega TEXT,
    status TEXT NOT NULL DEFAULT 'pendente',
    materiaId INTEGER NOT NULL,
    usuarioId INTEGER NOT NULL,
    FOREIGN KEY (materiaId) REFERENCES materias(id),
    FOREIGN KEY (usuarioId) REFERENCES usuarios(id)
  );
`);

console.log("Banco de dados conectado e tabelas criadas!");

import bcrypt from "bcryptjs";
import jwt from"jsonwebtoken";

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "chave-secreta-trocar";

// CADASTRAR USUÁRIO
app.post("/usuarios", async (req, res) => {
  try {
    const { nome, email, senha } = req.body;

    if (!nome || !email || !senha) {
      return res.status(400).json({
        erro: "Nome, email e senha são obrigatórios"
      });
    }

    const senhaHash = await bcrypt.hash(senha, 10);

    const resultado = db.prepare(`
      INSERT INTO usuarios (nome, email, senha)
      VALUES (?, ?, ?)
    `).run(nome, email, senhaHash);

    res.status(201).json({
      id: resultado.lastInsertRowid,
      nome,
      email
    });

  } catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.status(409).json({
        erro: "Email já cadastrado"
      });
    }

    res.status(500).json({
      erro: "Erro ao cadastrar usuário"
    });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, senha } = req.body;

    const usuario = db.prepare(
      "SELECT * FROM usuarios WHERE email = ?"
    ).get(email);

    if (!usuario) {
      return res.status(401).json({
        erro: "Email ou senha incorretos"
      });
    }

    const senhaCorreta = await bcrypt.compare(
      senha,
      usuario.senha
    );

    if (!senhaCorreta) {
      return res.status(401).json({
        erro: "Email ou senha incorretos"
      });
    }

    const token = jwt.sign(
      { usuarioId: usuario.id },
      JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.status(200).json({
      mensagem: "Login realizado com sucesso",
      token,
      usuario: {
        id: usuario.id,
        nome: usuario.nome,
        email: usuario.email
      }
    });

  } catch (error) {
    res.status(500).json({
      erro: "Erro ao realizar login"
    });
  }
});
// CADASTRAR MATÉRIA
app.post("/materias", autenticarToken, (req, res) => {
  try {
    const { nome, descricao, professor, carga_horaria } = req.body;

    if (!nome || !carga_horaria) {
      return res.status(400).json({
        erro: "Nome e carga horária são obrigatórios"
      });
    }

    const resultado = db.prepare(`
      INSERT INTO materias (nome, descricao, professor, carga_horaria, usuarioId)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      nome,
      descricao || null,
      professor || null,
      carga_horaria,
      req.usuarioId
    );

    res.status(201).json({
      mensagem: "Matéria cadastrada com sucesso!",
      id: resultado.lastInsertRowid,
      nome,
      descricao,
      professor,
      carga_horaria,
      usuarioId: req.usuarioId
    });

  } catch (error) {
    res.status(500).json({
      erro: "Erro ao cadastrar matéria"
    });
  }
});
app.listen(3000, () => {
  console.log("Servidor rodando na porta 3000");
});
