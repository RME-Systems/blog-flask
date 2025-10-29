import sqlite3
from flask import Flask, render_template, request, redirect, url_for, flash, session, g, abort
from werkzeug.security import generate_password_hash, check_password_hash
import functools
import re
from markupsafe import Markup

app = Flask(__name__)

app.config['SECRET_KEY'] = 'RME-Syste'
DATABASE = 'blog.db'

@app.template_filter('nl2br')
def nl2br(value):

    if value is None:
        return ''

    _nl_re = re.compile(r'\r\n|\r|\n')

    return Markup(_nl_re.sub('<br>\n', str(value)))

def get_db_connection():

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():

    conn = get_db_connection()
    cursor = conn.cursor()
    

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    ''')
    

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    );
    ''')
    
    conn.commit()
    conn.close()

init_db()



@app.before_request
def load_logged_in_user():

    user_id = session.get('user_id')
    
    if user_id is None:
        g.user = None
    else:
        conn = get_db_connection()
        g.user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.close()

def login_required(view):

    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash('Debes iniciar sesión para ver esta página.', 'warning')
            return redirect(url_for('login'))
        return view(**kwargs)
    return wrapped_view

@app.route('/register', methods=['GET', 'POST'])
def register():

    if g.user:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if not username or not password:
            flash('Usuario y contraseña son requeridos.', 'danger')
            return render_template('register.html')
            
        password_hash = generate_password_hash(password)
        
        conn = get_db_connection()
        try:
            conn.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                         (username, password_hash))
            conn.commit()
            
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
            session.clear()
            session['user_id'] = user['id']
            
            flash('¡Registro exitoso! Has iniciado sesión.', 'success')
            return redirect(url_for('dashboard'))
            
        except sqlite3.IntegrityError:
            flash(f'El usuario "{username}" ya existe.', 'danger')
        finally:
            conn.close()
            
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():

    if g.user:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()
        
        error = None
        if user is None:
            error = 'Usuario incorrecto.'
        elif not check_password_hash(user['password_hash'], password):
            error = 'Contraseña incorrecta.'
            
        if error is None:
            session.clear()
            session['user_id'] = user['id']
            flash('Inicio de sesión exitoso.', 'success')
            return redirect(url_for('dashboard'))
            
        flash(error, 'danger')
            
    return render_template('login.html')

@app.route('/logout')
def logout():

    session.clear()
    flash('Has cerrado sesión.', 'info')
    return redirect(url_for('index'))

@app.route('/')
def index():

    conn = get_db_connection()
    posts = conn.execute('''
        SELECT p.id, p.title, p.content, p.created_at, u.username as author
        FROM posts p
        JOIN users u ON p.user_id = u.id
        ORDER BY p.created_at DESC
    ''').fetchall()
    conn.close()
    return render_template('index.html', posts=posts)

@app.route('/dashboard')
@login_required
def dashboard():

    conn = get_db_connection()
    posts = conn.execute('''
        SELECT id, title, content, created_at
        FROM posts
        WHERE user_id = ?
        ORDER BY created_at DESC
    ''', (g.user['id'],)).fetchall()
    conn.close()
    return render_template('dashboard.html', posts=posts)

@app.route('/post/new', methods=['GET', 'POST'])
@login_required
def new_post():

    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']
        
        if not title or not content:
            flash('Título y contenido son requeridos.', 'danger')
            return render_template('form_post.html')
            
        conn = get_db_connection()
        conn.execute('INSERT INTO posts (title, content, user_id) VALUES (?, ?, ?)',
                     (title, content, g.user['id']))
        conn.commit()
        conn.close()
        
        flash('Post creado exitosamente.', 'success')
        return redirect(url_for('dashboard'))
        
    return render_template('form_post.html', action="Crear")

def get_post(post_id):

    conn = get_db_connection()
    post = conn.execute('SELECT * FROM posts WHERE id = ?', (post_id,)).fetchone()
    conn.close()
    
    if post is None:
        abort(404, "El post no existe.")
        
    if post['user_id'] != g.user['id']:
        abort(403)
        
    return post

@app.route('/post/edit/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_post(id):

    post = get_post(id)
    
    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']
        
        if not title or not content:
            flash('Título y contenido son requeridos.', 'danger')
            return render_template('form_post.html', post=post, action="Editar")
            
        conn = get_db_connection()
        conn.execute('UPDATE posts SET title = ?, content = ? WHERE id = ?',
                     (title, content, id))
        conn.commit()
        conn.close()
        
        flash('Post actualizado.', 'success')
        return redirect(url_for('dashboard'))
        
    return render_template('form_post.html', post=post, action="Editar")

@app.route('/post/delete/<int:id>')
@login_required
def delete_post(id):

    get_post(id)
    
    conn = get_db_connection()
    conn.execute('DELETE FROM posts WHERE id = ?', (id,))
    conn.commit()
    conn.close()
    
    flash('Post eliminado.', 'danger')
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(debug=True)