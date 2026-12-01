"""Lab helpers: code that knows how to set up a specific test target (VAmPI).

This is kept separate from the engine on purpose. The engine (replay, detector)
is generic and knows nothing about VAmPI. Only this folder knows VAmPI-specific
details like how to log in. For a real target you would supply tokens instead.
"""
