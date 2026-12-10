# Variable

x = 5
y = "Hello, World!"
z = x + 10
a= "Python is awesome!"
print(x)
print(y)    
print(z)
print(a)

#Casting

b= str(3)    # b will be '3'
c= int(3)    # c will be 3
d= float(3)  # d will be 3.0

print(b)
print(c)
print(d)


# Type
print(type(b))
print(type(c))
print(type(d))

# Many Values to Multiple Variables

x,y,z = "raj" , "siyam" , "Donald trump"

print(x,y,z)

# Unpack a Collection
names = ["Emanual Macron","ZD Vence","Zohran mamdani","Tendulkar","Kohli","Dhoni"]
x,y,z,a,b,c = names
print(x,y,z,a,b,c)



x= "global variable"

def normal_function():
    print ("print function : " + x)
  
normal_function()

# Global Variables
#Example 1  
def local_variable():
    x = "local variable"
    print("i am local variable : " + x)

local_variable()

print("i am global variable : " + x)



#Example 2
# Crating Global Variable Inside a Function

def my_function():
    global global_variable 
    global_variable = "hello global variable"
    print("hello global inside function : " + global_variable)
my_function()

print("i am global variable outside function: " + global_variable)



