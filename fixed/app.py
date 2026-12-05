from flask import Flask, request, session, jsonify, redirect, abort
from flask_login import LoginManager, UserMixin, login_user, login_required, current_user

app = Flask(__name__)
app.secret_key = 'dev-key-for-lab-only'

# Имитация базы данных пользователей и счетов
users = {
    1: {'username': 'alice', 'password': 'alice123', 'bill': 'Счет Alice: 1000 рублей'},
    2: {'username': 'bob', 'password': 'bob123', 'bill': 'Счет Bob: 500 рублей'}
}

login_manager = LoginManager()
login_manager.init_app(app)

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    if int(user_id) in users:
        return User(int(user_id), users[int(user_id)]['username'])
    return None

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        uid = int(request.form['uid'])
        if uid in users and users[uid]['password'] == request.form['pwd']:
            login_user(User(uid, users[uid]['username']))
            return redirect('/')
    return '''
        <form method="post">
            UID: <input name="uid" value="1"><br>
            PWD: <input name="pwd" type="password"><br>
            <input type="submit">
        </form>
    '''

@app.route('/')
@login_required
def index():
    # Нормальная ссылка: только собственный счёт
    return f'''
        <h1>Добро пожаловать, {current_user.username}</h1>
        <a href="/bill?uid={current_user.id}">Просмотреть мой счёт</a>
        <p>Попробуйте изменить параметр uid в URL...</p>
    '''

# ✅ ИСПРАВЛЕНИЕ: владелец ресурса проверяется по сессии, а не по параметру запроса.
# Проверка идёт ДО поиска uid в базе, поэтому чужой и несуществующий uid
# дают одинаковый ответ 403 и не позволяют перебирать допустимые ID.
@app.route('/bill')
@login_required
def bill():
    uid = request.args.get('uid', type=int)
    if uid != current_user.id:
        abort(403)
    return f"<h2>Счёт пользователя {users[uid]['username']}</h2><p>{users[uid]['bill']}</p>"

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)
