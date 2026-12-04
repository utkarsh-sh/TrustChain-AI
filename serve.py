from waitress import serve
from run import app

if __name__ == "__main__":
    print("=" * 55)
    print("TRUSTCHAIN AI - LOCAL WSGI SERVER")
    print("http://127.0.0.1:5000")
    print("Simulation environment")
    print("=" * 55)

    serve(
        app,
        host="127.0.0.1",
        port=5000,
        threads=4
    )
