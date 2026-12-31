import os
import csv
from io import StringIO
from datetime import date
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, make_response, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from weasyprint import HTML
    PDF_DISPONIBLE = True
except Exception as e:
    print("AVISO: WeasyPrint no disponible, PDF desactivado:", e)
    HTML = None
    PDF_DISPONIBLE = False

import sqlite3

try:
    import psycopg2
    import psycopg2.extras
    HAS_PG = True
except ImportError:
    HAS_PG = False

# ---------- CONFIG ----------
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "cambia-esto-en-produccion")

DATABASE_URL = os.getenv("DATABASE_URL")
USE_PG = bool(DATABASE_URL and HAS_PG)

ROLES = ["admin", "vendedor", "viewer"]

# ---------- DB ----------
def get_db():
    if USE_PG:
        conn = psycopg2.connect(DATABASE_URL)
        conn.cursor_factory = psycopg2.extras.RealDictCursor
        return conn
    conn = sqlite3.connect("crm.db")
    conn.row_factory = sqlite3.Row
    return conn

def qmark():
    return "%s" if USE_PG else "?"

def scalar(row):
    """Devuelve el primer valor de una fila, funcione con sqlite3.Row, tuple o dict."""
    if row is None:
        return 0
    if isinstance(row, dict):
        return list(row.values())[0]
    return row[0]

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            rol TEXT NOT NULL DEFAULT 'vendedor'
        )
    """ if not USE_PG else """
        CREATE TABLE IF NOT EXISTS usuarios (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            rol TEXT NOT NULL DEFAULT 'vendedor'
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS clientes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            email TEXT,
            telefono TEXT,
            empresa TEXT,
            nif TEXT,
            direccion TEXT,
            lat REAL,
            lng REAL,
            notas TEXT,
            creado TEXT DEFAULT CURRENT_DATE
        )
    """ if not USE_PG else """
        CREATE TABLE IF NOT EXISTS clientes (
            id SERIAL PRIMARY KEY,
            nombre TEXT NOT NULL,
            email TEXT,
            telefono TEXT,
            empresa TEXT,
            nif TEXT,
            direccion TEXT,
            lat DOUBLE PRECISION,
            lng DOUBLE PRECISION,
            notas TEXT,
            creado TEXT DEFAULT CURRENT_DATE
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS ventas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cliente_id INTEGER NOT NULL,
            concepto TEXT NOT NULL,
            importe REAL NOT NULL DEFAULT 0,
            estado TEXT NOT NULL DEFAULT 'nuevo',
            fecha TEXT DEFAULT CURRENT_DATE,
            notas TEXT,
            FOREIGN KEY(cliente_id) REFERENCES clientes(id) ON DELETE CASCADE
        )
    """ if not USE_PG else """
        CREATE TABLE IF NOT EXISTS ventas (
            id SERIAL PRIMARY KEY,
            cliente_id INTEGER NOT NULL REFERENCES clientes(id) ON DELETE CASCADE,
            concepto TEXT NOT NULL,
            importe REAL NOT NULL DEFAULT 0,
            estado TEXT NOT NULL DEFAULT 'nuevo',
            fecha TEXT DEFAULT CURRENT_DATE,
            notas TEXT
        )
    """)
    cur.execute("SELECT COUNT(*) AS count FROM usuarios")
    count = scalar(cur.fetchone())
    if count == 0:
        cur.execute(
            "INSERT INTO usuarios (username, password_hash, rol) VALUES (%s,%s,%s)" if USE_PG
            else "INSERT INTO usuarios (username, password_hash, rol) VALUES (?,?,?)",
            ("admin", generate_password_hash("admin"), "admin")
        )
    conn.commit()
    conn.close()

# ---------- LOGIN ----------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

class User(UserMixin):
    def __init__(self, id, username, rol):
        self.id = id
        self.username = username
        self.rol = rol

@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM usuarios WHERE id = {qmark()}", (user_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    return User(row["id"], row["username"], row["rol"])

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or current_user.rol != "admin":
            flash("Solo administradores pueden acceder a esta sección")
            return redirect(url_for("index"))
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or current_user.rol not in roles:
                flash("No tienes permisos para esta acción")
                return redirect(url_for("index"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = get_db()
        cur = conn.cursor()
        cur.execute(f"SELECT * FROM usuarios WHERE username = {qmark()}", (username,))
        row = cur.fetchone()
        conn.close()
        if row and check_password_hash(row["password_hash"], password):
            login_user(User(row["id"], row["username"], row["rol"]))
            flash("Sesión iniciada")
            return redirect(url_for("index"))
        flash("Credenciales incorrectas")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# ---------- CAMBIO DE CONTRASEÑA PROPIA ----------
@app.route("/perfil/password", methods=["GET", "POST"])
@login_required
def perfil_password():
    if request.method == "POST":
        actual = request.form["actual"]
        nueva = request.form["nueva"]
        repetir = request.form["repetir"]
        if nueva != repetir:
            flash("Las contraseñas nuevas no coinciden")
            return redirect(url_for("perfil_password"))
        if len(nueva) < 4:
            flash("La contraseña debe tener al menos 4 caracteres")
            return redirect(url_for("perfil_password"))
        conn = get_db()
        cur = conn.cursor()
        cur.execute(f"SELECT * FROM usuarios WHERE id={qmark()}", (current_user.id,))
        row = cur.fetchone()
        if not row or not check_password_hash(row["password_hash"], actual):
            conn.close()
            flash("La contraseña actual no es correcta")
            return redirect(url_for("perfil_password"))
        cur.execute(f"UPDATE usuarios SET password_hash={qmark()} WHERE id={qmark()}",
                    (generate_password_hash(nueva), current_user.id))
        conn.commit()
        conn.close()
        flash("Contraseña actualizada")
        return redirect(url_for("index"))
    return render_template("perfil_password.html")

# ---------- USUARIOS (solo admin) ----------
@app.route("/usuarios")
@login_required
@admin_required
def usuarios():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, rol FROM usuarios ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return render_template("usuarios.html", usuarios=rows, roles=ROLES)

@app.route("/usuarios/nuevo", methods=["GET", "POST"])
@login_required
@admin_required
def usuario_nuevo():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        rol = request.form["rol"]
        if rol not in ROLES:
            flash("Rol inválido")
            return redirect(url_for("usuario_nuevo"))
        if not username or not password:
            flash("Usuario y contraseña son obligatorios")
            return redirect(url_for("usuario_nuevo"))
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                f"INSERT INTO usuarios (username, password_hash, rol) VALUES ({qmark()},{qmark()},{qmark()})",
                (username, generate_password_hash(password), rol)
            )
            conn.commit()
            flash("Usuario creado")
        except Exception as e:
            flash(f"Error: usuario ya existe o problema: {e}")
        conn.close()
        return redirect(url_for("usuarios"))
    return render_template("usuario_form.html", usuario=None, roles=ROLES)

@app.route("/usuarios/<int:uid>/editar", methods=["GET", "POST"])
@login_required
@admin_required
def usuario_editar(uid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM usuarios WHERE id={qmark()}", (uid,))
    usuario = cur.fetchone()
    if not usuario:
        conn.close()
        return "No encontrado", 404
    if request.method == "POST":
        rol = request.form["rol"]
        if rol not in ROLES:
            flash("Rol inválido")
            conn.close()
            return redirect(url_for("usuario_editar", uid=uid))
        cur.execute(f"UPDATE usuarios SET rol={qmark()} WHERE id={qmark()}", (rol, uid))
        nueva = request.form.get("password", "").strip()
        if nueva:
            if len(nueva) < 4:
                flash("La contraseña debe tener al menos 4 caracteres")
                conn.close()
                return redirect(url_for("usuario_editar", uid=uid))
            cur.execute(f"UPDATE usuarios SET password_hash={qmark()} WHERE id={qmark()}",
                        (generate_password_hash(nueva), uid))
        conn.commit()
        conn.close()
        flash("Usuario actualizado")
        return redirect(url_for("usuarios"))
    conn.close()
    return render_template("usuario_form.html", usuario=usuario, roles=ROLES)

@app.route("/usuarios/<int:uid>/borrar", methods=["POST"])
@login_required
@admin_required
def usuario_borrar(uid):
    if uid == current_user.id:
        flash("No puedes borrarte a ti mismo")
        return redirect(url_for("usuarios"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"DELETE FROM usuarios WHERE id={qmark()}", (uid,))
    conn.commit()
    conn.close()
    flash("Usuario eliminado")
    return redirect(url_for("usuarios"))

# ---------- INDEX / PANEL ----------
@app.route("/")
@login_required
def index():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM clientes")
    total_clientes = scalar(cur.fetchone())
    cur.execute("SELECT COUNT(*) FROM ventas")
    total_ventas = scalar(cur.fetchone())
    cur.execute("SELECT COALESCE(SUM(importe),0) FROM ventas WHERE estado='ganado'")
    importe_total = scalar(cur.fetchone())
    cur.execute("SELECT estado, COUNT(*) as n, COALESCE(SUM(importe),0) as total FROM ventas GROUP BY estado")
    por_estado = cur.fetchall()
    cur.execute("""
        SELECT c.nombre, COUNT(v.id) AS n, COALESCE(SUM(v.importe),0) AS total
        FROM clientes c JOIN ventas v ON v.cliente_id = c.id
        GROUP BY c.id ORDER BY total DESC LIMIT 5
    """)
    top_clientes = cur.fetchall()
    conn.close()
    return render_template("index.html",
                           total_clientes=total_clientes,
                           total_ventas=total_ventas,
                           importe_total=importe_total,
                           por_estado=por_estado,
                           top_clientes=top_clientes)

# ---------- INFORME ----------
@app.route("/informe")
@login_required
def informe():
    desde = request.args.get("desde", "").strip()
    hasta = request.args.get("hasta", "").strip()
    sql = """
        SELECT v.*, c.nombre AS cliente FROM ventas v
        JOIN clientes c ON c.id = v.cliente_id
        WHERE 1=1
    """
    params = []
    if desde:
        sql += f" AND v.fecha >= {qmark()}"
        params.append(desde)
    if hasta:
        sql += f" AND v.fecha <= {qmark()}"
        params.append(hasta)
    sql += " ORDER BY v.fecha DESC, v.id DESC"
    conn = get_db()
    cur = conn.cursor()
    cur.execute(sql, tuple(params))
    ventas = cur.fetchall()
    cur.execute("""
        SELECT c.nombre, COUNT(v.id) AS n, COALESCE(SUM(v.importe),0) AS total
        FROM clientes c LEFT JOIN ventas v ON v.cliente_id = c.id
        GROUP BY c.id ORDER BY total DESC
    """)
    por_cliente = cur.fetchall()
    conn.close()
    return render_template("informe.html", ventas=ventas, por_cliente=por_cliente,
                           desde=desde, hasta=hasta)

@app.route("/informe/export.csv")
@login_required
def informe_export_csv():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT v.fecha, c.nombre AS cliente, v.concepto, v.importe, v.estado
        FROM ventas v JOIN clientes c ON c.id = v.cliente_id
        ORDER BY v.fecha DESC, v.id DESC
    """)
    rows = cur.fetchall()
    conn.close()
    si = StringIO()
    si.write("\ufeff")
    cw = csv.writer(si)
    cw.writerow(["Fecha", "Cliente", "Concepto", "Importe", "Estado"])
    for r in rows:
        cw.writerow([r["fecha"], r["cliente"], r["concepto"], r["importe"], r["estado"]])
    out = make_response(si.getvalue())
    out.headers["Content-Disposition"] = "attachment; filename=informe.csv"
    out.headers["Content-type"] = "text/csv; charset=utf-8"
    return out

# ---------- CLIENTES ----------
@app.route("/clientes")
@login_required
def clientes():
    q = request.args.get("q", "").strip()
    conn = get_db()
    cur = conn.cursor()
    if q:
        cur.execute(
            f"SELECT * FROM clientes WHERE nombre LIKE {qmark()} OR empresa LIKE {qmark()} OR direccion LIKE {qmark()} ORDER BY id DESC",
            (f"%{q}%", f"%{q}%", f"%{q}%")
        )
    else:
        cur.execute("SELECT * FROM clientes ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    return render_template("clientes.html", clientes=rows, q=q)

@app.route("/clientes/nuevo", methods=["GET", "POST"])
@login_required
@role_required("admin", "vendedor")
def cliente_nuevo():
    if request.method == "POST":
        data = request.form
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            f"""INSERT INTO clientes (nombre,email,telefono,empresa,nif,direccion,lat,lng,notas)
                VALUES ({qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()})""",
            (data["nombre"], data.get("email"), data.get("telefono"),
             data.get("empresa"), data.get("nif"),
             data.get("direccion"), data.get("lat") or None, data.get("lng") or None,
             data.get("notas"))
        )
        conn.commit()
        conn.close()
        flash("Cliente creado")
        return redirect(url_for("clientes"))
    return render_template("cliente_form.html", cliente=None)

@app.route("/clientes/<int:cid>/editar", methods=["GET", "POST"])
@login_required
@role_required("admin", "vendedor")
def cliente_editar(cid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM clientes WHERE id={qmark()}", (cid,))
    cliente = cur.fetchone()
    if not cliente:
        conn.close()
        return "No encontrado", 404
    if request.method == "POST":
        data = request.form
        cur.execute(
            f"""UPDATE clientes SET nombre={qmark()},email={qmark()},telefono={qmark()},
                empresa={qmark()},nif={qmark()},direccion={qmark()},lat={qmark()},lng={qmark()},notas={qmark()}
                WHERE id={qmark()}""",
            (data["nombre"], data.get("email"), data.get("telefono"),
             data.get("empresa"), data.get("nif"),
             data.get("direccion"), data.get("lat") or None, data.get("lng") or None,
             data.get("notas"), cid)
        )
        conn.commit()
        conn.close()
        flash("Cliente actualizado")
        return redirect(url_for("clientes"))
    conn.close()
    return render_template("cliente_form.html", cliente=cliente)

@app.route("/clientes/<int:cid>/borrar", methods=["POST"])
@login_required
@role_required("admin")
def cliente_borrar(cid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"DELETE FROM clientes WHERE id={qmark()}", (cid,))
    conn.commit()
    conn.close()
    flash("Cliente eliminado")
    return redirect(url_for("clientes"))

# ---------- VENTAS ----------
ESTADOS = ["nuevo", "en_negociacion", "ganado", "perdido"]

@app.route("/ventas")
@login_required
def ventas():
    estado = request.args.get("estado", "").strip()
    cliente = request.args.get("cliente", "").strip()
    sql = """
        SELECT v.*, c.nombre AS cliente FROM ventas v
        JOIN clientes c ON c.id = v.cliente_id
        WHERE 1=1
    """
    params = []
    if estado:
        sql += f" AND v.estado = {qmark()}"
        params.append(estado)
    if cliente:
        sql += f" AND c.nombre LIKE {qmark()}"
        params.append(f"%{cliente}%")
    sql += " ORDER BY v.id DESC"
    conn = get_db()
    cur = conn.cursor()
    cur.execute(sql, tuple(params))
    rows = cur.fetchall()
    conn.close()
    return render_template("ventas.html", ventas=rows, estados=ESTADOS)

@app.route("/ventas/nueva", methods=["GET", "POST"])
@login_required
@role_required("admin", "vendedor")
def venta_nueva():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM clientes ORDER BY nombre")
    clientes_list = cur.fetchall()
    if request.method == "POST":
        data = request.form
        cur.execute(
            f"""INSERT INTO ventas (cliente_id,concepto,importe,estado,notas)
                VALUES ({qmark()},{qmark()},{qmark()},{qmark()},{qmark()})""",
            (data["cliente_id"], data["concepto"], float(data["importe"] or 0),
             data.get("estado", "nuevo"), data.get("notas"))
        )
        conn.commit()
        conn.close()
        flash("Venta creada")
        return redirect(url_for("ventas"))
    conn.close()
    return render_template("venta_form.html", venta=None, clientes=clientes_list, estados=ESTADOS)

@app.route("/ventas/<int:vid>/editar", methods=["GET", "POST"])
@login_required
@role_required("admin", "vendedor")
def venta_editar(vid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM ventas WHERE id={qmark()}", (vid,))
    venta = cur.fetchone()
    if not venta:
        conn.close()
        return "No encontrado", 404
    cur.execute("SELECT * FROM clientes ORDER BY nombre")
    clientes_list = cur.fetchall()
    if request.method == "POST":
        data = request.form
        cur.execute(
            f"""UPDATE ventas SET cliente_id={qmark()},concepto={qmark()},importe={qmark()},
                estado={qmark()},notas={qmark()} WHERE id={qmark()}""",
            (data["cliente_id"], data["concepto"], float(data["importe"] or 0),
             data.get("estado", "nuevo"), data.get("notas"), vid)
        )
        conn.commit()
        conn.close()
        flash("Venta actualizada")
        return redirect(url_for("ventas"))
    conn.close()
    return render_template("venta_form.html", venta=venta, clientes=clientes_list, estados=ESTADOS)

@app.route("/ventas/<int:vid>/borrar", methods=["POST"])
@login_required
@role_required("admin")
def venta_borrar(vid):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"DELETE FROM ventas WHERE id={qmark()}", (vid,))
    conn.commit()
    conn.close()
    flash("Venta eliminada")
    return redirect(url_for("ventas"))

# ---------- CSV ----------
@app.route("/clientes/export.csv")
@login_required
def clientes_export_csv():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM clientes")
    rows = cur.fetchall()
    conn.close()
    si = StringIO()
    si.write("\ufeff")
    cw = csv.writer(si)
    cw.writerow(["ID", "Nombre", "Email", "Teléfono", "Empresa", "NIF", "Dirección", "Lat", "Lng", "Notas", "Creado"])
    for r in rows:
        cw.writerow([r["id"], r["nombre"], r["email"] or "", r["telefono"] or "",
                     r["empresa"] or "", r["nif"] or "", r["direccion"] or "",
                     r["lat"] if r["lat"] is not None else "", r["lng"] if r["lng"] is not None else "",
                     r["notas"] or "", r["creado"]])
    out = make_response(si.getvalue())
    out.headers["Content-Disposition"] = "attachment; filename=clientes.csv"
    out.headers["Content-type"] = "text/csv; charset=utf-8"
    return out

@app.route("/ventas/export.csv")
@login_required
def ventas_export_csv():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT v.*, c.nombre AS cliente FROM ventas v
        JOIN clientes c ON c.id = v.cliente_id ORDER BY v.id
    """)
    rows = cur.fetchall()
    conn.close()
    si = StringIO()
    si.write("\ufeff")
    cw = csv.writer(si)
    cw.writerow(["ID", "Cliente", "Concepto", "Importe", "Estado", "Fecha", "Notas"])
    for r in rows:
        cw.writerow([r["id"], r["cliente"], r["concepto"], r["importe"],
                     r["estado"], r["fecha"], r["notas"] or ""])
    out = make_response(si.getvalue())
    out.headers["Content-Disposition"] = "attachment; filename=ventas.csv"
    out.headers["Content-type"] = "text/csv; charset=utf-8"
    return out

@app.route("/clientes/import.csv", methods=["POST"])
@login_required
@role_required("admin", "vendedor")
def clientes_import_csv():
    f = request.files.get("file")
    if not f:
        flash("No se ha subido archivo")
        return redirect(url_for("clientes"))
    content = f.read().decode("utf-8-sig")
    reader = csv.DictReader(StringIO(content))
    conn = get_db()
    cur = conn.cursor()
    inserted = 0
    for row in reader:
        nombre = (row.get("Nombre") or "").strip()
        if not nombre:
            continue
        cur.execute(
            f"""INSERT INTO clientes (nombre,email,telefono,empresa,nif,direccion,notas)
                VALUES ({qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()},{qmark()})""",
            (nombre, row.get("Email"), row.get("Teléfono"), row.get("Empresa"),
             row.get("NIF"), row.get("Dirección"), row.get("Notas"))
        )
        inserted += 1
    conn.commit()
    conn.close()
    flash(f"Importados {inserted} clientes")
    return redirect(url_for("clientes"))

# ---------- PDF ----------
@app.route("/ventas/<int:vid>/pdf")
@login_required
def venta_pdf(vid):
    if not PDF_DISPONIBLE:
        flash("La generación de PDF no está disponible en este equipo")
        return redirect(url_for("ventas"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"""
        SELECT v.*, c.nombre AS cliente, c.email, c.empresa, c.nif, c.direccion
        FROM ventas v JOIN clientes c ON c.id = v.cliente_id
        WHERE v.id = {qmark()}
    """, (vid,))
    venta = cur.fetchone()
    conn.close()
    if not venta:
        return "No encontrado", 404
    html = render_template("venta_pdf.html", venta=venta)
    pdf = HTML(string=html).write_pdf()
    response = make_response(pdf)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'inline; filename=venta_{vid}.pdf'
    return response

# ---------- INIT ----------
@app.before_request
def ensure_db():
    if not getattr(app, "_db_ready", False):
        try:
            init_db()
            app._db_ready = True
        except Exception as e:
            app.logger.exception("Error inicializando DB: %s", e)

# Crear tablas y admin por defecto al importar la app (Gunicorn no ejecuta __main__)
with app.app_context():
    try:
        init_db()
    except Exception as e:
        print("Aviso: no se pudo inicializar la BD al arrancar:", e)

if __name__ == "__main__":
    init_db()
    app.run(debug=True)