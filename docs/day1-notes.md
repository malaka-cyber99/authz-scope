# Day 1 notes

## My lab

| Item | Value |
| --- | --- |
| Laptop OS | Windows ... |
| RAM | ... GB |
| Docker Desktop version | `docker --version` |
| Ollama model | qwen2.5-coder:... |
| Burp Suite | Community Edition ... |

## Test log

| # | Request | Identity | Expected | Got (port 5000) | Got (port 5001) | Vulnerable? |
| --- | --- | --- | --- | --- | --- | --- |
| 6 | GET /books/v1/a_private_book | User A | 200 | | | - |
| 7 | GET /books/v1/a_private_book | User B | 401/403/404 | | | |
| 8 | GET /books/v1/a_private_book | No token | 401 | | | |
| 9 | PUT /users/v1/user_a/email | User B | 401/403 | | | |
| 11 | DELETE /users/v1/throwaway | User B | 401/403 | | | |
| 12 | GET /users/v1/_debug | No token | no secrets | | | |
| 13 | PUT /users/v1/user_a/password | User B | 401/403 | | | |

## What I learned today

- 
- 
- 
