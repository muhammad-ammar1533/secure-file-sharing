from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired, FileSize
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import EqualTo, InputRequired, Length, Regexp

MAX_FILE_BYTES = 10 * 1024 * 1024


class RegistrationForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda value: value.strip() if value else ""],
        validators=[
            InputRequired(),
            Length(min=3, max=30),
            Regexp(
                r"\A[A-Za-z0-9_]+\Z",
                message="Use letters, numbers, or underscores only.",
            ),
        ],
    )

    password = PasswordField(
        "Password",
        validators=[
            InputRequired(),
            Length(
                min=15,
                max=128,
                message="Use a password between 15 and 128 characters.",
            ),
        ],
    )

    confirm_password = PasswordField(
        "Confirm password",
        validators=[
            InputRequired(),
            EqualTo("password", message="Passwords must match."),
        ],
    )

    submit = SubmitField("Create account")


class LoginForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[lambda value: value.strip() if value else ""],
        validators=[
            InputRequired(),
            Length(min=3, max=30),
        ],
    )

    password = PasswordField(
        "Password",
        validators=[
            InputRequired(),
            Length(max=128),
        ],
    )

    submit = SubmitField("Log in")


class UploadForm(FlaskForm):
    file = FileField(
        "Choose a file",
        validators=[
            FileRequired(message="Please choose a file."),
            FileSize(
                max_size=MAX_FILE_BYTES,
                message="Choose a file no larger than 10 MB.",
            ),
        ],
    )

    submit = SubmitField("Upload")


class ShareForm(FlaskForm):
    username = StringField(
        "Username to share with",
        filters=[lambda value: value.strip() if value else ""],
        validators=[
            InputRequired(),
            Length(min=3, max=30),
            Regexp(
                r"\A[A-Za-z0-9_]+\Z",
                message="Use letters, numbers, or underscores only.",
            ),
        ],
    )

    submit = SubmitField("Give access")
