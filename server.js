const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const path = require("path");

require("dotenv").config();

const app = express();

const PORT = process.env.PORT || 3000;

app.use(express.json());

app.use(
    session({
        secret:
            process.env.SESSION_SECRET ||
            "CHANGE_THIS_SECRET",

        resave: false,

        saveUninitialized: false,

        cookie: {
            httpOnly: true,
            secure: false,
            sameSite: "lax",
            maxAge: 1000 * 60 * 60 * 24
        }
    })
);

app.use(
    express.static(
        path.join(__dirname, "public")
    )
);


/* =========================
   테스트용 사용자 저장소
   실제 운영에서는 DB 사용
========================= */

const users = new Map();


/* =========================
   테스트용 주문 저장소
========================= */

const orders = new Map();


/* =========================
   KYC 세션
========================= */

const kycSessions = new Map();


/* =========================
   유틸
========================= */

function validUsername(username) {
    return /^[A-Za-z0-9_-]{4,20}$/.test(
        username
    );
}

function validPassword(password) {
    return (
        typeof password === "string" &&
        password.length >= 8 &&
        password.length <= 100
    );
}


/* =========================
   서버 상태 확인
========================= */

app.get(
    "/ping",
    (req, res) => {

        res.status(200).json({
            success: true,
            status: "online",
            time: new Date().toISOString()
        });

    }
);


/* =========================
   KYC 시작
========================= */

app.post(
    "/api/kyc/start",
    (req, res) => {

        const state =
            crypto
                .randomBytes(32)
                .toString("hex");

        kycSessions.set(
            state,
            {
                createdAt: Date.now(),
                verified: false
            }
        );

        req.session.kycState = state;

        /*
         * 실제 KYC 업체 계약 후
         * 이 부분에서 업체 API를 호출하고
         * verificationUrl을 받아야 합니다.
         */

        res.json({
            success: true,
            kycReady: false,
            verificationUrl: null,
            message:
                "KYC 서비스 연동이 필요합니다."
        });
    }
);


/* =========================
   KYC 상태
========================= */

app.get(
    "/api/kyc/status",
    (req, res) => {

        const state =
            req.session.kycState;

        if (!state) {
            return res.json({
                verified: false
            });
        }

        const kyc =
            kycSessions.get(state);

        res.json({
            verified:
                !!kyc &&
                kyc.verified === true
        });
    }
);


/* =========================
   회원가입
========================= */

app.post(
    "/api/signup",
    async (req, res) => {

        try {

            const username =
                String(
                    req.body.username || ""
                ).trim();

            const password =
                String(
                    req.body.password || ""
                );

            if (!validUsername(username)) {
                return res.status(400).json({
                    success: false,
                    message:
                        "아이디는 영문, 숫자, _, -를 사용한 4~20자로 입력해주세요."
                });
            }

            if (!validPassword(password)) {
                return res.status(400).json({
                    success: false,
                    message:
                        "비밀번호는 8자 이상 입력해주세요."
                });
            }

            const key =
                username.toLowerCase();

            if (users.has(key)) {
                return res.status(409).json({
                    success: false,
                    message:
                        "이미 사용 중인 아이디입니다."
                });
            }


            /*
             * 실제 KYC 결과가 서버에서
             * 확인된 경우에만 가입 허용
             */

            const state =
                req.session.kycState;

            const kyc =
                state
                    ? kycSessions.get(state)
                    : null;

            if (
                !kyc ||
                kyc.verified !== true
            ) {
                return res.status(400).json({
                    success: false,
                    message:
                        "KYC 본인확인을 완료해주세요."
                });
            }


            const passwordHash =
                await bcrypt.hash(
                    password,
                    12
                );


            users.set(
                key,
                {
                    username,
                    passwordHash,
                    kycVerified: true,
                    createdAt:
                        new Date()
                }
            );


            if (state) {
                kycSessions.delete(state);
            }

            req.session.kycState = null;


            res.json({
                success: true,
                message:
                    "회원가입이 완료되었습니다."
            });

        } catch (error) {

            console.error(error);

            res.status(500).json({
                success: false,
                message:
                    "회원가입에 실패했습니다."
            });
        }
    }
);


/* =========================
   로그인
========================= */

app.post(
    "/api/login",
    async (req, res) => {

        try {

            const username =
                String(
                    req.body.username || ""
                )
                .trim()
                .toLowerCase();

            const password =
                String(
                    req.body.password || ""
                );


            const user =
                users.get(username);


            if (!user) {
                return res.status(401).json({
                    success: false,
                    message:
                        "아이디 또는 비밀번호가 올바르지 않습니다."
                });
            }


            const match =
                await bcrypt.compare(
                    password,
                    user.passwordHash
                );


            if (!match) {
                return res.status(401).json({
                    success: false,
                    message:
                        "아이디 또는 비밀번호가 올바르지 않습니다."
                });
            }


            req.session.user = {
                username:
                    user.username
            };


            res.json({
                success: true
            });

        } catch (error) {

            console.error(error);

            res.status(500).json({
                success: false,
                message:
                    "로그인에 실패했습니다."
            });
        }
    }
);


/* =========================
   현재 로그인 사용자
========================= */

app.get(
    "/api/me",
    (req, res) => {

        if (!req.session.user) {
            return res.json({
                loggedIn: false
            });
        }

        res.json({
            loggedIn: true,
            username:
                req.session.user.username
        });
    }
);


/* =========================
   로그아웃
========================= */

app.post(
    "/api/logout",
    (req, res) => {

        req.session.destroy(() => {

            res.json({
                success: true
            });

        });
    }
);


/* =========================
   구매 접근
========================= */

app.get(
    "/api/purchase-access",
    (req, res) => {

        if (!req.session.user) {
            return res.status(401).json({
                allowed: false
            });
        }

        res.json({
            allowed: true
        });
    }
);


/* =========================
   주문 생성
========================= */

app.post(
    "/api/orders",
    (req, res) => {

        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message:
                    "로그인이 필요합니다."
            });
        }


        const amount =
            Number(req.body.amount);

        const wallet =
            String(
                req.body.wallet || ""
            ).trim();


        if (
            !Number.isFinite(amount) ||
            amount <= 0
        ) {
            return res.status(400).json({
                success: false,
                message:
                    "올바른 구매 금액을 입력해주세요."
            });
        }


        if (!wallet) {
            return res.status(400).json({
                success: false,
                message:
                    "지갑 주소를 입력해주세요."
            });
        }


        const orderId =
            crypto
                .randomBytes(12)
                .toString("hex");


        const order = {

            orderId,

            username:
                req.session.user.username,

            coin: "LTC",

            amount,

            wallet,

            status:
                "PAYMENT_PENDING",

            createdAt:
                new Date()

        };


        orders.set(
            orderId,
            order
        );


        /*
         * 실제 토스 결제 연동 전에는
         * 여기서 결제를 완료 처리하지 않습니다.
         */


        res.json({

            success: true,

            orderId,

            message:
                "주문이 생성되었습니다. 결제 연동이 필요합니다."

        });

    }
);


/* =========================
   주문 내역
========================= */

app.get(
    "/api/orders",
    (req, res) => {

        if (!req.session.user) {
            return res.status(401).json({
                success: false
            });
        }


        const username =
            req.session.user.username;


        const result =
            Array.from(
                orders.values()
            )
            .filter(
                order =>
                    order.username ===
                    username
            );


        res.json({
            success: true,
            orders: result
        });

    }
);


/* =========================
   페이지
========================= */

app.get(
    "/",
    (req, res) => {

        res.sendFile(
            path.join(
                __dirname,
                "public",
                "home.html"
            )
        );

    }
);


/* =========================
   서버
========================= */

app.listen(
    PORT,
    "0.0.0.0",
    () => {

        console.log(
            `MOGI server running on port ${PORT}`
        );

    }
);