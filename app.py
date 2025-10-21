# app.py
# ------------------------------------------------------------
# Login POO con roles y permisos — Flask + MySQL (XAMPP)
# Patrones: Singleton (SistemaLogin), Factory (Roles desde DB), Strategy (Autorización)
# Front (HTML/CSS) intacto. Backend modificado para MySQL.
# ------------------------------------------------------------
from flask import Flask, request, redirect, url_for, session, render_template_string
import os, hashlib, hmac, secrets
import sys
from typing import List, Dict, Optional, Set
import pymysql
import pymysql.cursors

# ============= Config MySQL (XAMPP) =========================
DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("DB_PORT", "3306")),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASS", ""),
    "database": os.environ.get("DB_NAME", "login_paradigmas"),
    # ¡Importante! Esto hace que PyMySQL devuelva diccionarios
    "cursorclass": pymysql.cursors.DictCursor
}
POOL_NAME = "pool_login"
POOL_SIZE = int(os.environ.get("DB_POOL_SIZE", "5"))

# ============= Get DB (Sin Pool) ======================
# NO usamos un pool. Creamos una conexión nueva cada vez.
# Es menos eficiente, pero evita el bug de 'pooling'.

def get_db():
    """Crea y retorna una conexión NUEVA a la DB usando PyMySQL."""
    try:
        conn = pymysql.connect(**DB_CONFIG)
        return conn
    except pymysql.MySQLError as e:
        print(f"\n\n--- ERROR DE CONEXIÓN A MYSQL (PyMySQL) ---", file=sys.stderr)
        print(f"ERROR: {e}", file=sys.stderr)
        sys.stderr.flush()
        raise e
    
# ============= Utilidad de contraseñas (PBKDF2+salt) ========
class PasswordUtil:
    ALGO = "pbkdf2_sha256"
    ITER = 200_000
    SALT_BYTES = 16
    DKLEN = 32

    @staticmethod
    def hash_password(plain: str) -> str:
        salt = secrets.token_bytes(PasswordUtil.SALT_BYTES)
        dk = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, PasswordUtil.ITER, dklen=PasswordUtil.DKLEN)
        return f"{PasswordUtil.ALGO}${PasswordUtil.ITER}${salt.hex()}${dk.hex()}"

    @staticmethod
    def verify_password(plain: str, stored: str) -> bool:
        try:
            algo, iter_s, salt_hex, hash_hex = stored.split("$")
            if algo != PasswordUtil.ALGO:
                return False
            iterations = int(iter_s)
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(hash_hex)
            dk = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, iterations, dklen=len(expected))
            return hmac.compare_digest(dk, expected)
        except Exception:
            return False

# ============= Dominio: Permisos y Rol ======================
class Permisos:
    LECTURA = "LECTURA"
    EDICION = "EDICIÓN"
    APROBACION = "APROBACIÓN"
    DECISION = "DECISIÓN"
    CONTROL = "CONTROL"
    GESTION_TOTAL = "GESTIÓN_TOTAL"

    @staticmethod
    def todos() -> List[str]:
        return [
            Permisos.LECTURA, Permisos.EDICION, Permisos.APROBACION,
            Permisos.DECISION, Permisos.CONTROL, Permisos.GESTION_TOTAL
        ]

class Rol:
    def __init__(self, nombre: str, permisos: List[str]):
        self.nombre = nombre
        self.permisos: Set[str] = set(permisos)

    def tiene_permiso(self, accion: str) -> bool:
        return accion in self.permisos or Permisos.GESTION_TOTAL in self.permisos

# ============= Strategy de Autorización =====================
class AuthorizationStrategy:
    def is_allowed(self, rol: Rol, accion: str) -> bool:
        raise NotImplementedError

class DefaultAuthorizationStrategy(AuthorizationStrategy):
    def is_allowed(self, rol: Rol, accion: str) -> bool:
        return rol.tiene_permiso(accion)

class AdminAuthorizationStrategy(AuthorizationStrategy):
    def is_allowed(self, rol: Rol, accion: str) -> bool:
        return True

# ============= RoleFactory (desde MySQL) ====================
class RoleFactory:
    @staticmethod
    def from_db_by_name(nombre: str) -> Rol:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT id FROM roles WHERE nombre=%s", (nombre,))
            row = cur.fetchone()
            if not row:
                raise ValueError(f"Rol desconocido: {nombre}")
            rol_id = row["id"]
            cur.execute("""
                SELECT p.nombre FROM permisos p
                JOIN rol_permisos rp ON rp.permiso_id = p.id
                WHERE rp.rol_id=%s
            """, (rol_id,))
            permisos = [r["nombre"] for r in cur.fetchall()]
            return Rol(nombre, permisos)
        finally:
            cur.close()
            conn.close()

    @staticmethod
    def from_db_by_id(rol_id: int) -> Rol:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT nombre FROM roles WHERE id=%s", (rol_id,))
            row = cur.fetchone()
            if not row:
                raise ValueError(f"Rol con id {rol_id} no existe")
            nombre = row["nombre"]
            cur.execute("""
                SELECT p.nombre FROM permisos p
                JOIN rol_permisos rp ON rp.permiso_id = p.id
                WHERE rp.rol_id=%s
            """, (rol_id,))
            permisos = [r["nombre"] for r in cur.fetchall()]
            return Rol(nombre, permisos)
        finally:
            cur.close()
            conn.close()

# ============= Usuario ======================================
class Usuario:
    def __init__(self, user_id: int, nombre_usuario: str, password_hash: str, rol: Rol):
        self.__id = user_id
        self.__nombre_usuario = nombre_usuario
        self.__password_hash = password_hash
        self.__rol = rol

    @property
    def id(self) -> int:
        return self.__id

    @property
    def nombre_usuario(self) -> str:
        return self.__nombre_usuario

    @property
    def rol(self) -> Rol:
        return self.__rol

    def validar_clave(self, entrada: str) -> bool:
        return PasswordUtil.verify_password(entrada, self.__password_hash)


# ============= Servicio de Auditoría (Observer) =============
class AuditoriaService:
    """
    Observer que registra eventos del sistema en la base de datos.
    Usa PyMySQL para conectarse.
    """
    def registrar_evento(self, usuario_id: Optional[int], accion: str, resultado: str):
        # Usamos una conexión nueva para la auditoría
        conn = get_db() 
        try:
            # Buscamos la IP desde el request de Flask
            ip = request.remote_addr if 'request' in globals() else 'Sistema'
            cur = conn.cursor()
            query = """
                INSERT INTO eventos_auditoria (usuario_id, accion, resultado, ip) 
                VALUES (%s, %s, %s, %s)
            """
            cur.execute(query, (usuario_id, accion, resultado, ip))
            conn.commit()
        except Exception as e:
            print(f"--- ERROR AL AUDITAR: {e} ---", file=sys.stderr)
            conn.rollback() # Deshace la inserción si falla
        finally:
            cur.close()
            conn.close()

    def update(self, *args, **kwargs):
        """ Método que llama el Observable (SistemaLogin) """
        print(f"AUDITORIA (OBSERVER): Recibí un evento -> {kwargs}")
        self.registrar_evento(
            usuario_id=kwargs.get('usuario_id'),
            accion=kwargs.get('accion'),
            resultado=kwargs.get('resultado')
        )

    
# ============= SistemaLogin (Singleton) =====================
class _Singleton(type):
    _instances: Dict = {}
    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super(_Singleton, cls).__call__(*args, **kwargs)
        return cls._instances[cls]

class SistemaLogin(metaclass=_Singleton):
    def __init__(self):
        self.__strategy_default = DefaultAuthorizationStrategy()
        self.__strategy_admin = AdminAuthorizationStrategy()
        self.__observers: List[AuditoriaService] = []
        
    # --- NUEVO (Observer) ---
    def attach(self, observer: AuditoriaService):
        if observer not in self.__observers:
            self.__observers.append(observer)

    # --- NUEVO (Observer) ---
    def detach(self, observer: AuditoriaService):
        self.__observers.remove(observer)

    # --- NUEVO (Observer) ---
    def notify(self, **kwargs):
        for observer in self.__observers:
            observer.update(**kwargs)
    
    def obtener_todos_los_roles(self) -> List[Dict]:
        """ Devuelve una lista de todos los roles (id y nombre) """
        conn = get_db()
        try:
            cur = conn.cursor() # Ya devuelve Dict por el config
            cur.execute("SELECT id, nombre FROM roles")
            return cur.fetchall()
        finally:
            cur.close()
            conn.close()
            
    def registrar_usuario(self, username: str, clave_plana: str, rol_nombre: str, auditor_user_id: Optional[int] = None):
        # Inserta un usuario con rol existente
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT id FROM roles WHERE nombre=%s", (rol_nombre,))
            rol = cur.fetchone()
            if not rol:
                raise ValueError("Rol inválido")
            rol_id = rol["id"]
            cur.execute(
                "INSERT INTO usuarios(username, password_hash, rol_id) VALUES (%s, %s, %s)",
                (username, PasswordUtil.hash_password(clave_plana), rol_id)
            )
            conn.commit()
            # --- ¡NUEVO! Notificar al auditor ---
            self.notify(accion="USER_CREATED", resultado=f"Usuario {username} creado con rol {rol_nombre}", usuario_id=auditor_user_id)
        except Exception as e:
            conn.rollback()
            # --- ¡NUEVO! Notificar al auditor ---
            self.notify(accion="USER_CREATE_FAIL", resultado=str(e), usuario_id=auditor_user_id)
            raise e # Relanzamos el error para que la ruta lo maneje
        finally:
            cur.close()
            conn.close()

    def _user_row_to_obj(self, row: Dict) -> Usuario:
        rol = RoleFactory.from_db_by_id(row["rol_id"])
        return Usuario(row["id"], row["username"], row["password_hash"], rol)

    def autenticar(self, nombre: str, clave: str) -> Optional[Usuario]:
        conn = get_db()
        user_id_audit = None # Para auditoría
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM usuarios WHERE username=%s", (nombre,))
            row = cur.fetchone()
            
            if row is None:
                # --- MODIFICADO (Notificar) ---
                self.notify(accion="LOGIN_ATTEMPT", resultado="FAIL_NOT_FOUND", usuario_id=None)
                return None
            
            user_id_audit = row["id"] # Guardamos el ID para auditar
            user = self._user_row_to_obj(row)

            if user.validar_clave(clave):
                # --- MODIFICADO (Notificar) ---
                self.notify(accion="LOGIN_SUCCESS", resultado="OK", usuario_id=user.id)
                return user
            
            # --- MODIFICADO (Notificar) ---
            self.notify(accion="LOGIN_ATTEMPT", resultado="FAIL_PASSWORD", usuario_id=user.id)
            return None
        finally:
            cur.close()
            conn.close()

    def autorizar(self, usuario: Usuario, accion: str) -> bool:
        if usuario.rol.nombre == "Administrador del Sistema":
            return self.__strategy_admin.is_allowed(usuario.rol, accion)
        return self.__strategy_default.is_allowed(usuario.rol, accion)
# ... (después de obtener_todos_los_roles()) ...

    def get_documento(self):
        """ Obtiene el documento central (siempre ID=1) """
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM documento_central WHERE id = 1")
            doc = cur.fetchone()
            if not doc:
                # Si no existe, lo creamos para evitar errores
                cur.execute("INSERT INTO documento_central (id, contenido, estado) VALUES (1, 'Documento vacío', 'Pendiente')")
                conn.commit()
                cur.execute("SELECT * FROM documento_central WHERE id = 1")
                doc = cur.fetchone()
            return doc
        finally:
            cur.close()
            conn.close()

    def update_documento(self, contenido: str, auditor_user_id: int):
        """ Actualiza el contenido del documento """
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE documento_central SET contenido = %s WHERE id = 1", (contenido,))
            conn.commit()
            self.notify(accion="DOC_EDIT", resultado="Documento actualizado", usuario_id=auditor_user_id)
        except Exception as e:
            conn.rollback()
            self.notify(accion="DOC_EDIT_FAIL", resultado=str(e), usuario_id=auditor_user_id)
            raise e
        finally:
            cur.close()
            conn.close()

    def update_estado_documento(self, estado: str, auditor_user_id: int):
        """ Actualiza el estado del documento (Aprobado/Rechazado) """
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE documento_central SET estado = %s WHERE id = 1", (estado,))
            conn.commit()
            self.notify(accion="DOC_DECISION", resultado=f"Documento {estado}", usuario_id=auditor_user_id)
        except Exception as e:
            conn.rollback()
            self.notify(accion="DOC_DECISION_FAIL", resultado=str(e), usuario_id=auditor_user_id)
            raise e
        finally:
            cur.close()
            conn.close()

    def delete_documento(self, auditor_user_id: int):
        """ Borra el contenido del documento (para CONTROL) """
        conn = get_db()
        try:
            cur = conn.cursor()
            # Por seguridad, no lo borramos, lo vaciamos
            cur.execute("UPDATE documento_central SET contenido = 'BORRADO', estado = 'Borrado' WHERE id = 1")
            conn.commit()
            self.notify(accion="DOC_CONTROL_DELETE", resultado="Documento borrado", usuario_id=auditor_user_id)
        except Exception as e:
            conn.rollback()
            self.notify(accion="DOC_CONTROL_FAIL", resultado=str(e), usuario_id=auditor_user_id)
            raise e
        finally:
            cur.close()
            conn.close()
            
# ============= App web (Flask) — FRONT ======================
app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY", os.urandom(16))

# 👇 Instancia global del singleton para usar en las rutas
sistema = SistemaLogin()

# --- NUEVO (Conectar Observer) ---
auditor = AuditoriaService()
sistema.attach(auditor)
# --- FIN NUEVO ---

# --- Plantilla base + fragmentos (sin extends) --------------
BASE_TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>{{ title }}</title>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<style>
  :root { --bg:#0f172a; --panel:#111827; --muted:#9ca3af; --text:#e5e7eb; --accent:#22d3ee; --danger:#ef4444; --ok:#10b981; }
  * { box-sizing:border-box; }
  body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Ubuntu, Cantarell, Noto Sans, Helvetica Neue, Arial; background:linear-gradient(120deg,#0b1020,#0f172a 40%,#0b1020); color:var(--text); }
  .container { max-width: 920px; margin: 4rem auto; padding: 0 1rem; }
  .card { background:linear-gradient(180deg,#141a2b,#0f172a); border:1px solid #1f2937; border-radius:20px; padding: 1.25rem; box-shadow: 0 20px 60px rgba(0,0,0,.35), inset 0 1px 0 rgba(255,255,255,.02); }
  .grid { display:grid; gap:1rem; }
  .grid-2 { grid-template-columns: repeat(2, minmax(0,1fr)); }
  h1 { font-size: clamp(1.5rem, 2.5vw, 2rem); margin:0 0 .75rem 0; letter-spacing:.5px; }
  p { color: var(--muted); margin:.25rem 0 .75rem 0; }
  label { font-size:.9rem; color: var(--muted); display:block; margin-bottom:.35rem; }
  input[type=text], input[type=password] { width:100%; padding:.85rem 1rem; background:#0b1220; border:1px solid #1f2937; border-radius:12px; color:var(--text); outline:none; }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(34,211,238,.15); }
  .btn { background: linear-gradient(180deg, #24d0ec, #08bcd4 60%, #08bcd4); color:#06202a; border:none; padding:.85rem 1.1rem; border-radius:12px; font-weight:700; cursor:pointer; transition: all .15s ease; }
  .btn:hover { transform: translateY(-1px); filter: brightness(1.05); }
  .badge { display:inline-block; padding:.35rem .6rem; border-radius:999px; border:1px solid #1f2937; background:#0b1220; color:#cbd5e1; font-size:.75rem; }
  .row { display:flex; gap:.5rem; align-items:center; flex-wrap:wrap; }
  .actions { display:flex; flex-wrap:wrap; gap:.5rem; margin-top:.25rem; }
  .pill { padding:.5rem .8rem; border-radius:999px; background:#0b1220; border:1px solid #1f2937; }
  .pill a { color:#cbd5e1; text-decoration:none; }
  .ok { color:var(--ok); }
  .danger { color:var(--danger); }
  .footer { text-align:center; color:#64748b; margin-top:1rem; font-size:.85rem; }
  .hr { height:1px; background:linear-gradient(90deg, transparent, #1f2937, transparent); margin:1rem 0; border:0; }
  .right { text-align:right; }
</style>
</head>
<body>
<div class="container">
  {{ content|safe }}
  <div class="footer">Login POO · Flask · MySQL (XAMPP) · PBKDF2 · Roles & Permisos</div>
</div>
</body>
</html>
"""

LOGIN_TEMPLATE = """
  <div class="card grid">
    <div>
      <h1>Inicio de sesión</h1>
      <p>Control de acceso por rol con permisos granulares.</p>
      {% if error %}<p class="danger"><strong>{{ error }}</strong></p>{% endif %}
      <form method="post" action="{{ url_for('login') }}" class="grid">
        <div>
          <label>Usuario</label>
          <input type="text" name="username" placeholder="ej: juan" required />
        </div>
        <div>
          <label>Clave</label>
          <input type="password" name="password" placeholder="••••••" required />
        </div>
        <div class="row right">
          <button class="btn" type="submit">Ingresar</button>
        </div>
      </form>
    </div>
  </div>
"""

DASHBOARD_TEMPLATE = """
  <div class="card grid">
    <div class="row" style="justify-content: space-between; align-items: flex-start;">
      <div> <div class="row">
          <h1 style="margin-right:.5rem;">Bienvenido, {{ user.nombre_usuario }}</h1>
          <span class="badge">{{ user.rol.nombre }}</span>
        </div>
      </div>
      <div> <span class="pill" style="background-color: var(--accent);"><a href="{{ url_for('ver_documento') }}" style="color: var(--bg); font-weight: bold;">Ir al Documento Central</a></span>
      </div>
    </div>
    
    <p style="margin-top: 1rem;">Estas son las acciones disponibles para tu rol:</p>
    <div class="actions">
      {% for accion in acciones %}
        <span class="pill" style="background-color: #0b1220;">{{ accion }}</span>
      {% endfor %}
    </div>
    
    <div class="hr"></div> 

    <div class="grid grid-2">
      <div class="card">
        <h1>Panel</h1>
        <p>Accede al documento para probar tus permisos.</p>
        <div class="actions">
          
          {% for a in todas %}
            <span class="pill"><a href="{{ url_for('ver_documento') }}">{{ "Probar: " + a }}</a></span>
          {% endfor %}
          
        </div>
      </div>
      <div class="card">
        <h1>Sesión</h1>
        <p class="muted">Gestiona tu sesión actual.</p>
        <div class="actions">
          <span class="pill"><a href="{{ url_for('logout') }}">Cerrar sesión</a></span>

          {% if user.rol.tiene_permiso(Permisos.GESTION_TOTAL) %}
          <span class="pill" style="background-color: var(--accent);"><a href="{{ url_for('admin_panel') }}" style="color: var(--bg); font-weight: bold;">Panel de Administración</a></span>
          {% endif %}

        </div>
      </div>
    </div>
  </div>
"""

ACCION_TEMPLATE = """
  <div class="card grid">
    <div class="row">
      <h1>Acción: {{ accion }}</h1>
      <span class="badge">{{ user.rol.nombre }}</span>
    </div>
    {% if permitido %}
      <p class="ok"><strong>Acceso permitido.</strong> Tienes permiso para <em>{{ accion }}</em>.</p>
    {% else %}
      <p class="danger"><strong>Acceso denegado.</strong> Tu rol no cuenta con el permiso <em>{{ accion }}</em>.</p>
    {% endif %}
    <div class="actions">
      <span class="pill"><a href="{{ url_for('dashboard') }}">Volver al panel</a></span>
    </div>
  </div>
"""


ADMIN_TEMPLATE = """
  <div class="card grid">
    <div class="row">
      <h1 style="margin-right:.5rem;">Panel de Administración</h1>
      <span class="badge">{{ user.rol.nombre }}</span>
    </div>
    <p>Gestión de usuarios del sistema.</p>
    
    <div class="hr"></div>

    <div class="card">
      <h1>Crear Nuevo Usuario</h1>
      <p>Crea un nuevo usuario y asígnale un rol.</p>
      {% if error %}<p class="danger"><strong>{{ error }}</strong></p>{% endif %}
      {% if exito %}<p class="ok"><strong>{{ exito }}</strong></p>{% endif %}

      <form method="post" action="{{ url_for('admin_crear_usuario') }}" class="grid">
        <div>
          <label>Nombre de Usuario</label>
          <input type="text" name="username" placeholder="ej: perez" required />
        </div>
        <div>
          <label>Clave</label>
          <input type="password" name="password" placeholder="••••••" required />
        </div>
        <div>
          <label>Asignar Rol</label>
          <select name="rol_nombre" style="width:100%; padding:.85rem 1rem; background:#0b1220; border:1px solid #1f2937; border-radius:12px; color:var(--text); outline:none;">
            {% for rol in roles %}
              <option value="{{ rol.nombre }}">{{ rol.nombre }}</option>
            {% endfor %}
          </select>
        </div>
        <div class="row right">
          <button class="btn" type="submit">Crear Usuario</button>
        </div>
      </form>
    </div>

    <div class="actions">
      <span class="pill"><a href="{{ url_for('dashboard') }}">Volver al panel</a></span>
    </div>
  </div>
"""
# ... (después de ADMIN_TEMPLATE)

DOCUMENTO_TEMPLATE = """
  <div class="card grid">
    <div class="row">
      <h1 style="margin-right:.5rem;">Documento Central</h1>
      <span class="badge">{{ user.rol.nombre }}</span>
    </div>
    <p>Estado actual: <strong style="color: var(--accent);">{{ doc.estado }}</strong></p>

    <div class="card" style="background-color: #0b1220;">
      <p>Contenido del documento:</p>
      <pre style="color: var(--text); white-space: pre-wrap; font-family: inherit;">{{ doc.contenido }}</pre>
    </div>

    {% if user.rol.tiene_permiso(Permisos.EDICION) %}
    <div class="hr"></div>
    <form method="post" action="{{ url_for('editar_documento') }}" class="grid">
      <h2>Editar Documento</h2>
      <textarea name="contenido" rows="6" style="width:100%; padding:.85rem 1rem; background:#0b1220; border:1px solid #1f2937; border-radius:12px; color:var(--text); outline:none;">{{ doc.contenido }}</textarea>
      <div class="row right">
        <button class="btn" type="submit">Guardar Cambios</button>
      </div>
    </form>
    {% endif %}

    {% if user.rol.tiene_permiso(Permisos.DECISION) %}
    <div class="hr"></div>
    <form method="post" action="{{ url_for('decidir_documento') }}" class="grid">
      <h2>Tomar Decisión</h2>
      <div class="actions">
        <button class="btn" name="decision" value="Aprobado" style="background: var(--ok); color: #fff;">Aprobar</button>
        <button class="btn" name="decision" value="Rechazado" style="background: var(--danger); color: #fff;">Rechazar</button>
      </div>
    </form>
    {% endif %}
    
    {% if user.rol.tiene_permiso(Permisos.CONTROL) %}
    <div class="hr"></div>
    <form method="post" action="{{ url_for('borrar_documento') }}" class="grid">
      <h2>Control</h2>
      <div class="actions">
        <button class="btn" style="background: var(--danger); color: #fff;" onclick="return confirm('¿Está seguro que desea borrar el contenido de este documento?')">Borrar Contenido (CONTROL)</button>
      </div>
    </form>
    {% endif %}

    <div class="actions" style="margin-top: 1rem;">
      <span class="pill"><a href="{{ url_for('dashboard') }}">Volver al panel</a></span>
    </div>
  </div>
"""

def render_page(fragment_template: str, **kwargs):
    content_html = render_template_string(fragment_template, **kwargs)
    return render_template_string(BASE_TEMPLATE, content=content_html, **kwargs)

def load_session_user() -> Optional[Usuario]:
    user_id = session.get("user_id")
    if not user_id:
        return None
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM usuarios WHERE id=%s", (user_id,))
        row = cur.fetchone()
        if not row:
            return None
        return sistema._user_row_to_obj(row)
    finally:
        cur.close()
        conn.close()

# ============= Rutas ========================================

@app.route("/", methods=["GET"])
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_page(LOGIN_TEMPLATE, title="Login", error=None)

# ... (después de @app.route("/accion/<nombre>")) ...

@app.route("/admin", methods=["GET"])
def admin_panel():
    user = load_session_user()
    if not user:
        return redirect(url_for("index"))

    # --- ¡SEGURIDAD RBAC! ---
    # Solo usuarios con GESTION_TOTAL pueden ver esto
    if not sistema.autorizar(user, Permisos.GESTION_TOTAL):
        return render_page(ACCION_TEMPLATE, title="Acceso Denegado", user=user, accion="Panel de Admin", permitido=False)

    # Si tiene permiso, cargamos los roles y mostramos el panel
    roles = sistema.obtener_todos_los_roles()
    return render_page(ADMIN_TEMPLATE, 
        title="Panel de Admin", 
        user=user, 
        roles=roles,
        error=session.pop('error', None), # Para mostrar errores
        exito=session.pop('exito', None)  # Para mostrar éxito
    )

@app.route("/admin/crear_usuario", methods=["POST"])
def admin_crear_usuario():
    user = load_session_user()
    if not user:
        return redirect(url_for("index"))

    # --- ¡SEGURIDAD RBAC! ---
    if not sistema.autorizar(user, Permisos.GESTION_TOTAL):
        return redirect(url_for("dashboard")) # Lo echamos

    # Obtenemos los datos del formulario
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    rol_nombre = request.form.get("rol_nombre", "")

    try:
        # Llamamos al sistema, pasando nuestro ID para la auditoría
        sistema.registrar_usuario(username, password, rol_nombre, auditor_user_id=user.id)
        session['exito'] = f"Usuario '{username}' creado exitosamente."
    except Exception as e:
        session['error'] = f"Error al crear usuario: {e}"

    return redirect(url_for("admin_panel"))

# ... (después de @app.route("/admin/crear_usuario"))

@app.route("/documento", methods=["GET"])
def ver_documento():
    user = load_session_user()
    if not user:
        return redirect(url_for("index"))

    # ¡SEGURIDAD! Solo quien tiene LECTURA puede ver.
    if not sistema.autorizar(user, Permisos.LECTURA):
        return render_page(ACCION_TEMPLATE, title="Acceso Denegado", user=user, accion="Documento", permitido=False)
    
    doc = sistema.get_documento()
    return render_page(DOCUMENTO_TEMPLATE,
        title="Documento Central",
        user=user,
        doc=doc,
        Permisos=Permisos # Para que el {% if %} en el HTML funcione
    )

@app.route("/documento/editar", methods=["POST"])
def editar_documento():
    user = load_session_user()
    if not user: return redirect(url_for("index"))

    # ¡SEGURIDAD! Solo quien tiene EDICIÓN puede guardar.
    if not sistema.autorizar(user, Permisos.EDICION):
        return redirect(url_for("dashboard"))
    
    contenido = request.form.get("contenido")
    sistema.update_documento(contenido, user.id)
    return redirect(url_for("ver_documento"))

@app.route("/documento/decidir", methods=["POST"])
def decidir_documento():
    user = load_session_user()
    if not user: return redirect(url_for("index"))

    # ¡SEGURIDAD! Solo quien tiene DECISIÓN puede aprobar.
    if not sistema.autorizar(user, Permisos.DECISION):
        return redirect(url_for("dashboard"))
    
    decision = request.form.get("decision") # "Aprobado" o "Rechazado"
    sistema.update_estado_documento(decision, user.id)
    return redirect(url_for("ver_documento"))

@app.route("/documento/borrar", methods=["POST"])
def borrar_documento():
    user = load_session_user()
    if not user: return redirect(url_for("index"))

    # ¡SEGURIDAD! Solo quien tiene CONTROL puede borrar.
    if not sistema.autorizar(user, Permisos.CONTROL):
        return redirect(url_for("dashboard"))
    
    sistema.delete_documento(user.id)
    return redirect(url_for("ver_documento"))




@app.route("/login", methods=["POST"])
def login():
    nombre = request.form.get("username","").strip()
    clave = request.form.get("password","")
    user = sistema.autenticar(nombre, clave)
    if not user:
        return render_page(LOGIN_TEMPLATE, title="Login", error="Credenciales inválidas.")
    session["user_id"] = user.id
    return redirect(url_for("dashboard"))

@app.route("/dashboard", methods=["GET"])
def dashboard():
    user = load_session_user()
    if not user:
        return redirect(url_for("index"))
    acciones = [a for a in Permisos.todos() if sistema.autorizar(user, a)]
    
    # --- ¡¡AQUÍ ESTÁ EL ARREGLO!! ---
    # Le pasamos la clase 'Permisos' al HTML
    return render_page(DASHBOARD_TEMPLATE,
        title="Panel",
        user=user,
        acciones=acciones,
        todas=Permisos.todos(),
        Permisos=Permisos # <-- ¡ESTA ES LA LÍNEA QUE ARREGLA EL BUG!
    )

@app.route("/accion/<nombre>", methods=["GET"])
def accion(nombre: str):
    user = load_session_user()
    if not user:
        return redirect(url_for("index"))
    permitido = sistema.autorizar(user, nombre)
    return render_page(ACCION_TEMPLATE, title=f"Acción {nombre}", user=user, accion=nombre, permitido=permitido)

@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("index"))

# ============= Arranque =====================================
if __name__ == "__main__":
    # Render asigna un puerto dinámicamente a través de la variable de entorno PORT
    port = int(os.environ.get("PORT", 5000))
    # El host '0.0.0.0' es necesario para que sea visible fuera del contenedor de Render
    # Ponemos debug=False porque gunicorn ya maneja los workers
    app.run(debug=False, host='0.0.0.0', port=port)