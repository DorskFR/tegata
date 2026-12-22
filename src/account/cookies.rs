use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use time::Duration;

use super::service::CHALLENGE_TTL;
use crate::app::Settings;

pub const SESSION_COOKIE: &str = "tegata_session";
const CHALLENGE_COOKIE: &str = "tegata_challenge";

fn cookie(name: &'static str, value: String, max_age: Duration, secure: bool) -> Cookie<'static> {
    Cookie::build((name, value))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(max_age)
        .build()
}

pub fn session(jar: &CookieJar) -> Option<&str> {
    jar.get(SESSION_COOKIE).map(Cookie::value)
}

pub fn challenge(jar: &CookieJar) -> Option<&str> {
    jar.get(CHALLENGE_COOKIE).map(Cookie::value)
}

pub fn new_session(settings: &Settings, token: String) -> Cookie<'static> {
    cookie(
        SESSION_COOKIE,
        token,
        Duration::hours(i64::from(settings.session_hours)),
        settings.secure_cookies(),
    )
}

pub fn new_challenge(settings: &Settings, ceremony: String) -> Cookie<'static> {
    cookie(CHALLENGE_COOKIE, ceremony, CHALLENGE_TTL, settings.secure_cookies())
}

pub fn no_session() -> Cookie<'static> {
    Cookie::build(SESSION_COOKIE).path("/").build()
}

pub fn no_challenge() -> Cookie<'static> {
    Cookie::build(CHALLENGE_COOKIE).path("/").build()
}
