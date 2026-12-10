# Python Data Types
"""
Every value in Python has a **data type**. Use `type(x)` to check it.

## Text Type

| Example               | Data Type | Meaning                          |
|-----------------------|-----------|----------------------------------|
| `x = "Hello World"`   | `str`     | Text / string (inside quotes)    |

## Numeric Types

| Example     | Data Type | Meaning                                   |
|-------------|-----------|-------------------------------------------|
| `x = 20`    | `int`     | Whole number (no decimal part)            |
| `x = 20.5`  | `float`   | Number with a decimal part                |
| `x = 1j`    | `complex` | Complex number (real + imaginary part)    |

## Sequence Types

| Example                              | Data Type | Meaning                                        |
|--------------------------------------|-----------|------------------------------------------------|
| `x = ["apple", "banana", "cherry"]`  | `list`    | Ordered collection, **can be changed**         |
| `x = ("apple", "banana", "cherry")`  | `tuple`   | Ordered collection, **cannot be changed**      |
| `x = range(6)`                       | `range`   | Sequence of numbers (0 to 5)                   |

## Mapping Type

| Example                           | Data Type | Meaning                                 |
|-----------------------------------|-----------|-----------------------------------------|
| `x = {"name": "John", "age": 36}` | `dict`    | Collection of key-value pairs           |

## Set Types

| Example                                        | Data Type   | Meaning                                      |
|------------------------------------------------|-------------|----------------------------------------------|
| `x = {"apple", "banana", "cherry"}`            | `set`       | Unique items, no fixed order                 |
| `x = frozenset({"apple", "banana", "cherry"})` | `frozenset` | Same as a set, but **cannot be changed**     |

## Boolean Type

| Example     | Data Type | Meaning                   |
|-------------|-----------|---------------------------|
| `x = True`  | `bool`    | Only `True` or `False`    |

## Binary Types

| Example                      | Data Type    | Meaning                                     |
|------------------------------|--------------|---------------------------------------------|
| `x = b"Hello"`               | `bytes`      | Binary data (cannot be changed)             |
| `x = bytearray(5)`           | `bytearray`  | Binary data (can be changed)                |
| `x = memoryview(bytes(5))`   | `memoryview` | Access binary data without copying it       |

## None Type

| Example     | Data Type  | Meaning                               |
|-------------|------------|---------------------------------------|
| `x = None`  | `NoneType` | "Nothing" / an empty value            |

## How to Check a Type

```python
x = 20
print(type(x))   # <class 'int'>
```
"""