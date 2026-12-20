"""Autenticação segura do DIO Agent.

Substitui a versão anterior, que montava a consulta SQL com f-string
(SQL injection) e comparava a senha em texto puro.

Esquema esperado (SQLite):
    CREATE TABLE usuario (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL
    );

Formato de password_hash:
    pbkdf2_sha256$<iteracoes>$<salt_hex>$<hash_hex>

Use hash_password() para criar hashes de senhas novas e
migrar_senhas_legadas() uma única vez para bancos que ainda guardam
senhas em texto puro.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sqlite3
from contextlib import closing
from typing import Optional

logger = logging.getLogger(__name__)

_ACESSO_PERMITIDO = "Acesso Permitido!"
_ACESSO_NEGADO = "Acesso Negado!"

_PBKDF2_ALGORITHM = "sha256"
_PBKDF2_ITERATIONS = 600_000
_SALT_BYTES = 16
_DIGEST_BYTES = 32
_MAX_USERNAME_LENGTH = 150
_MAX_PASSWORD_LENGTH = 1024
_MIN_ITERATIONS = 100_000
_MAX_ITERATIONS = 2_000_000

# Hash de uma senha aleatória desconhecida, gerado com o mesmo custo de
# verificação. Evita que a existência de um usuário seja inferida por tempo.
_HASH_DUMMY = (
    "pbkdf2_sha256$600000$cd3dc3e774f07ceee5f6e1429f28c985$"
    "3c56dfed57e7b91f41aac0b763291a0a875fd341302c8642758be30bd8320bd1"
)


def hash_password(senha: str, *, iteracoes: int = _PBKDF2_ITERATIONS) -> str:
    """Retorna um hash PBKDF2-HMAC-SHA256 com salt aleatório por senha."""
    if not isinstance(senha, str):
        raise TypeError("senha deve ser uma string")
    if len(senha) > _MAX_PASSWORD_LENGTH:
        raise ValueError("senha muito longa")
    if isinstance(iteracoes, bool) or not isinstance(iteracoes, int):
        raise TypeError("iteracoes deve ser um inteiro")
    if not (_MIN_ITERATIONS <= iteracoes <= _MAX_ITERATIONS):
        # Sem esse limite, um chamador poderia criar hashes com pouquíssimas
        # rodadas (ou com um valor que a verificação rejeitaria depois).
        raise ValueError(
            f"iteracoes deve estar entre {_MIN_ITERATIONS} e {_MAX_ITERATIONS}"
        )

    salt = os.urandom(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        _PBKDF2_ALGORITHM, senha.encode("utf-8"), salt, iteracoes
    )
    return f"pbkdf2_sha256${iteracoes}${salt.hex()}${digest.hex()}"


def _verificar_senha(senha: str, hash_armazenado: Optional[str]) -> bool:
    """Verifica a senha contra um hash PBKDF2 em tempo constante."""
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes_txt, salt_hex, digest_hex = hash_armazenado.split("$")
        if algoritmo != "pbkdf2_sha256":
            return False
        iteracoes = int(iteracoes_txt)
        if not (_MIN_ITERATIONS <= iteracoes <= _MAX_ITERATIONS):
            return False
        salt = bytes.fromhex(salt_hex)
        digest_esperado = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError, TypeError):
        return False

    if len(salt) != _SALT_BYTES or len(digest_esperado) != _DIGEST_BYTES:
        return False

    digest = hashlib.pbkdf2_hmac(
        _PBKDF2_ALGORITHM, senha.encode("utf-8"), salt, iteracoes
    )
    return hmac.compare_digest(digest, digest_esperado)


def fazer_login(
    usuario: str,
    senha: str,
    db_path: str = "banco_de_dados.db",
) -> str:
    """Verifica credenciais sem interpolar entrada em SQL.

    A consulta usa parâmetros vinculados (`?`); a senha nunca é comparada
    como texto puro. As mensagens de retorno são as da versão original para
    não quebrar chamadores, mas o chamador deve tratar o resultado como
    booleano e não registrar a senha.
    """
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return _ACESSO_NEGADO
    if not usuario or len(usuario) > _MAX_USERNAME_LENGTH:
        return _ACESSO_NEGADO
    if len(senha) > _MAX_PASSWORD_LENGTH:
        return _ACESSO_NEGADO

    try:
        with closing(sqlite3.connect(db_path, timeout=5)) as conexao:
            conexao.row_factory = sqlite3.Row
            cursor = conexao.cursor()
            cursor.execute(
                "SELECT password_hash FROM usuario WHERE username = ? LIMIT 1",
                (usuario,),
            )
            linha = cursor.fetchone()
    except sqlite3.Error:
        logger.warning("Falha ao consultar o banco de dados durante o login")
        return _ACESSO_NEGADO

    if linha is None:
        # Mantém o custo de CPU próximo ao caso de usuário existente.
        _verificar_senha(senha, _HASH_DUMMY)
        return _ACESSO_NEGADO

    if _verificar_senha(senha, linha["password_hash"]):
        return _ACESSO_PERMITIDO
    return _ACESSO_NEGADO


def migrar_senhas_legadas(db_path: str = "banco_de_dados.db") -> int:
    """Converte a coluna texto puro `password` para hashes PBKDF2.

    Executar UMA vez em janela de manutenção, com backup do banco. Depois
    disso, remover/neutralizar esta função do fluxo de aplicação. A migração
    assume que os valores eram texto puro; hashes em outros formatos precisam
    ser tratados separadamente.

    Se a tabela tiver as duas colunas (`password` e `password_hash`), os
    registros sem hash são convertidos a partir do texto puro e a coluna
    `password` é removida ao final, para que ela não continue guardando
    credenciais em claro. Se algum hash não corresponder à senha legada, a
    migração aborta sem alterar nada, evitando bloquear usuários.
    """
    with closing(sqlite3.connect(db_path, timeout=5)) as conexao:
        cursor = conexao.cursor()
        colunas = {row[1] for row in cursor.execute("PRAGMA table_info(usuario)")}

        tem_legada = "password" in colunas
        tem_hash = "password_hash" in colunas

        if not tem_legada and not tem_hash:
            raise RuntimeError(
                "tabela 'usuario' não possui 'password' nem 'password_hash'"
            )

        if not tem_hash:
            # SQLite 3.25+ (2018) suporta RENAME COLUMN. Como a coluna
            # renomeada só existe em texto puro, todos os valores são
            # legados e serão convertidos no loop abaixo.
            cursor.execute("ALTER TABLE usuario RENAME COLUMN password TO password_hash")
            cursor.execute("SELECT rowid, password_hash FROM usuario")
            linhas = [(rowid, None, valor) for rowid, valor in cursor.fetchall()]
            remover_coluna_legada = False
        elif tem_legada:
            cursor.execute("SELECT rowid, password_hash, password FROM usuario")
            linhas = cursor.fetchall()
            remover_coluna_legada = True
        else:
            return 0

        migradas = 0
        for rowid, hash_atual, senha_legada in linhas:
            if senha_legada is None:
                continue

            texto = str(senha_legada)
            if hash_atual is None or hash_atual == "":
                if texto.startswith("pbkdf2_sha256$"):
                    # Provavelmente a coluna já guarda um hash em formato
                    # inesperado: não rehashizar um hash como se fosse senha.
                    raise RuntimeError(
                        f"valor do rowid {rowid} já parece um hash; "
                        "migração abortada sem alterações"
                    )
                hash_atual = hash_password(texto)
                cursor.execute(
                    "UPDATE usuario SET password_hash = ? WHERE rowid = ?",
                    (hash_atual, rowid),
                )
                migradas += 1

            # Só remove a coluna texto puro depois de validar cada hash
            # contra a senha legada, para não perder o acesso dos usuários.
            if not _verificar_senha(texto, hash_atual):
                raise RuntimeError(
                    f"hash inconsistente no rowid {rowid}; "
                    "migração abortada sem alterações"
                )

        if remover_coluna_legada:
            # SQLite 3.35+ suporta DROP COLUMN. Se falhar, a exceção faz o
            # rollback e o operador precisa remover a coluna manualmente.
            cursor.execute("ALTER TABLE usuario DROP COLUMN password")

        conexao.commit()
        return migradas