"""
Vì sao không nên lưu mật khẩu trực tiếp vào database?
-> Khi lưu mật khẩu trực tiếp vào database, nếu csdl bị tấn công hoặc rò rỉ có thể dẫn đến
bị đánh cắp tài khoản, mất dữ liệu người dùng

Vì sao cùng một mật khẩu nhưng hai lần băm có thể tạo ra hai chuỗi hash khác nhau?
-> Vì trước khi băm, mật khẩu đã được cộng thêm chuỗi salt (ngẫu nhiên) dẫn đến tạo ra 1 chuỗi
băm hoàn toàn mới (không bị trùng)

Salt có tác dụng gì trong việc chống Rainbow Table?
-> Khi thêm salt ngẫu nhiên vào mật khẩu, chuỗi hash cuối cùng không chỉ phụ thuộc vào mật 
khẩu mà còn phụ thuộc vào salt độc nhất của từng người dùng. Kẻ tấn công sẽ không thể dùng một 
Rainbow Table chung chung để dò tìm

"""

import bcrypt


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    hash_bytes = bcrypt.hashpw(password_bytes, salt)
    return hash_bytes.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    password_bytes = plain_password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")
    return bcrypt.checkpw(password_bytes, hashed_bytes)


password = "Rikkei@123"
hashed_password = hash_password(password)
print(hashed_password)
print(verify_password("Rikkei@123", hashed_password))
print(verify_password("Rikkei@456", hashed_password))
