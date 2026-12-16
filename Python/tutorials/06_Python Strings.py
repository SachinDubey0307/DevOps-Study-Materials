# Python does not have a character data type, a single character is simply a string with a length of 1.

print("\nCharacter in a String")
a="Hello, World!"
print(a[8])


# Looping Through a String
print("\nLooping Through a String")
for a in "Hello, World!":
  print(a)


# Length of a String
print("\nLength of a String")
b="Hello, World!"
print(len(b)) 

# Check if a certain phrase or character is present in a string:
print("if_else condition")
txt = "The best things in life are free!"
if "free" in txt:
  print("Yes, 'free' is present.")
else:
  print("No, 'free' is NOT present.")


# Given bolean value, evaluate if a certain phrase or character is present in a string:
txt = "The best things in life are free!"
print("free" in txt)
print ("me" not in txt)

if "free" in txt:
  print("Yes, 'free' is present.")
else:
  print("No, 'free' is NOT present.")


  # Python - Slicing Strings
c= 'hello,brother'
print(c[2:5]) # returns characters from position 2 to 5 (not included)

print(c[:5]) # returns characters from the beginning to position 5 (not included)

#Slice To the End
print(c[2:]) # returns characters from position 2 to the end

#negative Indexing
b = "Hello, World!"
print(b[-5:-2])


#  ============================ Python - Modify Strings +============================

#upper Case & Lower Case
d= "hello, broTherher"
print(d.upper())
print(d.lower())
print(d.capitalize())
print(d.strip()) # returns a trimmed version of the string
print(d.replace("h", "J"))


# split() method returns a list where the text between the specified separator becomes the list items.
e= "hello, brother, how are you?"
print(e.split(",")) # returns ['hello', ' brother', ' how are you?']


#Python - String Concatenation
#String Concatenation

a= "Hello"
b= "World"  
c= "hello brother"
d= a + " " + b+ " " + c
age= 32
print("string concatenation  : " , d + 'and I am ' + str(age))


# Python - Format - Strings
# String Format

# first way
name = "John"
age = 32
city = "New York"
print("My name is {name} and I am {age} years old. I live in {city}".format(name=name, age=age, city=city))

# second way
agee = 32
txt = f"My name is John, I am {agee} years old."
print(txt)


# Python - Escape Characters
# Escape Characters
escape_string = "We are the so-called \"Vikings\" from the north."
print(escape_string)




